//! Build on blocking threads and publish complete, immutable rule sets.
//! Only writers serialize. Ordinary static sets don't need a read guard.
use anyhow::{Context, Result, ensure};
use arc_swap::ArcSwap;
use axum::{
    Router,
    extract::Request,
    http::{Method, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use std::{
    collections::HashMap,
    fs,
    net::{SocketAddr, TcpListener},
    os::unix::fs::MetadataExt,
    sync::Arc,
    time::{Duration, SystemTime},
};
use tokio::{sync::Mutex, task::JoinSet};

#[cfg(all(target_os = "linux", target_has_atomic = "64"))]
mod profile;

#[derive(Clone, Copy)]
enum Profile {
    Trace,
    Cpu,
    Heap,
}

pub fn profiling_enabled(address: Option<SocketAddr>) -> bool {
    cfg!(all(target_os = "linux", target_has_atomic = "64"))
        && address.is_some_and(|a| a.ip().to_canonical().is_loopback())
        && std::env::var_os("MOSDNS_PPROF").is_some_and(|v| v == "1")
}

impl Profile {
    const SAMPLING: bool = cfg!(all(
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ));
    const LOCKS: bool = Self::SAMPLING && cfg!(feature = "lock-profile");
    const TASKS: bool = Self::SAMPLING && cfg!(tokio_unstable);
    fn configured() -> Self {
        if !Self::SAMPLING {
            return Self::Trace;
        }
        if heap_active() { Self::Heap } else { Self::Cpu }
    }
}

fn heap_active() -> bool {
    #[cfg(all(
        feature = "heap-profile",
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    if let Some(ctl) = jemalloc_pprof::PROF_CTL.as_ref() {
        return ctl.try_lock().is_ok_and(|ctl| ctl.activated());
    }
    false
}

pub enum Snapshot<T> {
    Fixed(T),
    Live(ArcSwap<T>),
}

impl<T> Snapshot<T> {
    pub fn with<R>(&self, f: impl FnOnce(&T) -> R) -> R {
        match self {
            Self::Fixed(data) => f(data),
            Self::Live(data) => f(&data.load()),
        }
    }
}

#[derive(PartialEq)]
struct Stamp {
    dev: u64,
    ino: u64,
    size: u64,
    modified: SystemTime,
}

fn stat(files: &[String]) -> Result<Vec<Stamp>> {
    files
        .iter()
        .map(|path| {
            let m = fs::metadata(path).with_context(|| format!("stat {path}"))?;
            Ok(Stamp {
                dev: m.dev(),
                ino: m.ino(),
                size: m.len(),
                modified: m.modified()?,
            })
        })
        .collect()
}

pub(crate) type Job = Arc<Mutex<Box<dyn FnMut(bool) -> Result<()> + Send>>>;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Api {
    pub(super) http: String,
    status: Option<bool>,
    status_details: bool,
    auth: Option<crate::auth::Config>,
    token: String,
}

impl Api {
    fn address(&self) -> Result<crate::config::Address> {
        ensure!(!self.http.starts_with('@'), "API requires a TCP address");
        crate::config::Address::parse(&self.http, true)
    }

    pub(crate) fn auth_config(&self) -> Option<crate::auth::Config> {
        let mut cfg = self.auth.clone().unwrap_or_default();
        if !self.token.is_empty() {
            if cfg.token.is_empty() {
                cfg.token = self.token.clone();
            } else {
                cfg.tokens.push(crate::auth::StaticToken {
                    name: "config".to_owned(),
                    token: self.token.clone(),
                    scope: crate::auth::Scope::Admin,
                });
            }
        }
        cfg.is_enabled().then_some(cfg)
    }

    pub fn status_builder(&self) -> Result<Option<crate::status::Builder>> {
        if self.enabled() {
            let crate::config::Address::Inet { host, .. } = self.address()? else {
                unreachable!("validated TCP address")
            };
            // Decide before DNS resolution, just like APIConfig.statusEnabled.
            // Address normalizes host case, so check the original spelling too.
            let original = self.http.rsplit_once(':').unwrap().0;
            let local = matches!(original, "localhost" | "[localhost]")
                || host
                    .split('%')
                    .next()
                    .unwrap()
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.to_canonical().is_loopback());
            if self.status.unwrap_or(local) {
                return Ok(Some(crate::status::Builder::new(self.status_details)));
            }
        }
        Ok(None)
    }

    pub fn enabled(&self) -> bool {
        !self.http.is_empty()
    }
}

#[derive(Default)]
pub struct Registry {
    pub status: Option<crate::status::Builder>,
    pub metrics: prometheus::Registry,
    pub selectors: Vec<Arc<crate::selector::Selector>>,
    pub reverse: crate::cache::api::ReverseRoutes,
    pub limiters: HashMap<String, Arc<crate::limiter::Limiter>>,
    pub caches: crate::cache::api::Caches,
    pub inline_caches: Vec<Arc<crate::cache::Cache>>,
    manual: HashMap<String, Job>,
    timers: Vec<(String, Duration, Job)>,
}

pub struct Options {
    pub auto: bool,
    pub manual: bool,
    pub seconds: u64,
}

const STATUS_GET: &[&str] = &[
    "/status",
    "/status/",
    "/status/app.js",
    "/status/auth.js",
    "/status/cache.js",
    "/status/style.css",
    "/status/flow.js",
    "/status/graph",
    "/status/upstreams",
];

fn directory_reply(header: bytes::Bytes, entries: bytes::Bytes) -> axum::response::Response {
    use bytes::Buf;
    (
        [
            ("content-type", "text/plain; charset=utf-8"),
            ("cache-control", "no-store"),
            ("x-content-type-options", "nosniff"),
        ],
        header.chain(entries),
    )
        .into_response()
}

// Go returns its API directory when the status page isn't mounted.
fn help_routes(directory: bytes::Bytes, disabled_local: bool) -> Router {
    use axum::routing::{MethodFilter, on};
    let route = |path: &'static str, method: &'static str, filter| {
        let header = bytes::Bytes::from(format!("Invalid request {method} {path}\n\n"));
        let entries = directory.clone();
        on(
            filter,
            move || async move { directory_reply(header, entries) },
        )
    };
    let mut router = Router::new().route("/", route("/", "GET", MethodFilter::GET));
    if disabled_local {
        for &path in STATUS_GET {
            router = router.route(path, route(path, "GET", MethodFilter::GET));
        }
        router = router.route(
            "/status/trace",
            route("/status/trace", "POST", MethodFilter::POST),
        );
    }
    router
}

fn invalid_request(method: &Method, uri: &Uri, directory: bytes::Bytes) -> Response {
    let header = format!("Invalid request {method} {}\n\n", uri.path());
    directory_reply(header.into(), directory)
}

// Install this only on the loopback router, before adding plugin and
// profiling routes. Neither the query string nor the body belongs in help.
fn local_method_help(mut router: Router, directory: bytes::Bytes) -> Router {
    use axum::routing::head;
    let help =
        move |req: Request| async move { invalid_request(req.method(), req.uri(), directory) };
    // Axum otherwise treats HEAD as GET. Go returns directory metadata
    // instead of running the asset or metrics handler.
    for path in STATUS_GET.iter().copied().chain(["/", "/metrics"]) {
        router = router.route(path, head(help.clone()));
    }
    router.method_not_allowed_fallback(help)
}

impl Registry {
    pub fn new(api: &Api) -> Result<Self> {
        let reg = Self {
            status: api.status_builder()?,
            ..Self::default()
        };
        crate::metrics::register_build_info(&reg.metrics)?;
        Ok(reg)
    }

    // Like Go's CheckConfig, validate plugins without building the API
    // graph. Keep the address diagnostic, but never print a configured
    // value here: it may have come from a dotenv expansion.
    pub fn offline(api: &Api) -> Self {
        if api.enabled() && api.address().is_err() {
            diagnostic!("warning: invalid api.http address; server startup will fail");
        }
        Self::default()
    }

    pub fn register<T: Send + Sync + 'static>(
        &mut self,
        tag: &str,
        opts: Options,
        files: Vec<String>,
        build: impl Fn() -> Result<T> + Send + 'static,
    ) -> Result<Arc<Snapshot<T>>> {
        ensure!(
            opts.seconds <= i64::MAX as u64 / 1_000_000_000,
            "invalid reload_interval"
        );
        if !opts.auto && !opts.manual {
            return Ok(Arc::new(Snapshot::Fixed(build()?)));
        }
        ensure!(!files.is_empty(), "reload requires a rule file");
        let mut last = stat(&files)?;
        let data = build()?;
        ensure!(stat(&files)? == last, "rule files changed while loading");
        let snapshot = Arc::new(Snapshot::Live(ArcSwap::from_pointee(data)));
        let current = snapshot.clone();
        let job: Job = Arc::new(Mutex::new(Box::new(move |force| {
            let before = stat(&files)?;
            if !force && before == last {
                return Ok(());
            }
            let next = build()?;
            ensure!(stat(&files)? == before, "rule files changed while loading");
            let Snapshot::Live(slot) = &*current else {
                unreachable!()
            };
            // Readers cannot retain a guard outside with(). Keep the last
            // reference on this blocking thread to avoid dropping a large
            // index on a DNS worker when a query spans the exchange.
            let old = slot.swap(Arc::new(next));
            while Arc::strong_count(&old) != 1 {
                std::thread::sleep(Duration::from_millis(1));
            }
            last = before;
            Ok(())
        })));
        if opts.manual {
            ensure!(!tag.is_empty(), "manual reload needs a tag");
            self.manual.insert(tag.to_owned(), job.clone());
        }
        if opts.auto {
            let seconds = if opts.seconds == 0 { 60 } else { opts.seconds };
            self.timers
                .push((tag.to_owned(), Duration::from_secs(seconds), job));
        }
        Ok(snapshot)
    }

    pub(crate) fn validate_mounts(&self) -> Result<()> {
        let mut roots = std::collections::HashSet::new();
        for tag in self
            .caches
            .keys()
            .chain(self.manual.keys())
            .chain(self.reverse.keys())
        {
            ensure!(roots.insert(mount_root(tag)), "duplicate plugin API mount");
        }
        Ok(())
    }

    // chi.Walk visits a mount's literal children before its wildcard,
    // then walks that plugin's routes. A more specific mount can win
    // dispatch without removing a parent action from this list.
    fn plugin_directory(&self, local: bool) -> Vec<(String, &'static str)> {
        let mut entries = Vec::new();
        let mut add = |tag: &str, action: &'static str, method: &'static str| {
            let root = if local {
                mount_root(tag)
            } else {
                "{tag}/".to_owned()
            };
            entries.push((root, action, method));
        };
        for key in self.caches.keys() {
            add(key, "dump", "GET");
            add(key, "flush", "GET");
            add(key, "load_dump", "POST");
        }
        for key in self.reverse.keys() {
            add(key, "", "GET");
        }
        for key in self.manual.keys() {
            add(key, "reload", "POST");
        }
        entries.sort_unstable_by(|(a, op, method), (b, other, verb)| {
            let order = if a.starts_with(b) || b.starts_with(a) {
                b.len().cmp(&a.len())
            } else {
                a.cmp(b)
            };
            order.then_with(|| (op, method).cmp(&(other, verb)))
        });
        entries.dedup();
        entries
            .into_iter()
            .map(|(root, action, method)| {
                // Keep ordinary text readable on loopback. Escape control
                // characters and ambiguous URL delimiters in configured tags.
                let root = if local
                    && root.chars().any(|c| {
                        c.is_control()
                            || matches!(c, '%' | '?' | '#' | '\\' | '\u{2028}' | '\u{2029}')
                    }) {
                    tag_path(&root)
                } else {
                    root
                };
                (format!("/plugins/{root}{action}"), method)
            })
            .collect()
    }

    // Build the API directory once. Do not publish plugin names on wildcards.
    fn directory(&self, local: bool, profile: Option<Profile>) -> bytes::Bytes {
        use std::fmt::Write;
        let mut paths = vec![("/metrics".to_owned(), "GET")];
        if self.status.is_some() {
            for &path in STATUS_GET {
                paths.push((path.to_owned(), "GET"));
            }
            paths.push(("/status/trace".to_owned(), "POST"));
        }
        if let Some(profile) = profile {
            let analysis: &[&str] = match profile {
                Profile::Heap => &["/heap", "/allocs"],
                Profile::Cpu => &["/profile", "/symbol"],
                Profile::Trace => &[],
            };
            if Profile::SAMPLING {
                paths.push(("/debug/pprof/threadcreate".to_owned(), "GET"));
            }
            if Profile::LOCKS {
                for name in ["block", "mutex"] {
                    paths.push((format!("/debug/pprof/{name}"), "GET"));
                }
            }
            if Profile::TASKS {
                paths.push(("/debug/pprof/goroutine".to_owned(), "GET"));
            }
            for path in ["", "/", "/cmdline", "/trace"].iter().chain(analysis) {
                paths.push((format!("/debug/pprof{path}"), "GET"));
            }
        }
        paths.sort_unstable();
        let at = paths.partition_point(|(path, _)| path.as_str() < "/plugins/");
        paths.splice(at..at, self.plugin_directory(local));
        let mut body = String::from("Available api urls:\n");
        for (path, method) in paths {
            writeln!(body, "{method} {path}").unwrap();
        }
        body.into()
    }

    pub fn bind(self, api: Api) -> Result<Background> {
        let socket = if api.http.is_empty() {
            if !self.manual.is_empty() {
                diagnostic!("manual_reload requires api.http to expose the reload endpoint");
            }
            None
        } else {
            let addr = api
                .address()?
                .resolve(true)?
                .context("API requires a TCP address")?;
            if api.status.is_none() && self.status.is_some() {
                ensure!(
                    addr.ip().to_canonical().is_loopback(),
                    "API status requires loopback or explicit status option"
                );
            }
            let listener =
                crate::tcp::bind(addr, false).with_context(|| format!("bind API {addr}"))?;
            Some(listener)
        };
        let auth = if socket.is_some() {
            api.auth_config()
                .map(crate::auth::Auth::new)
                .transpose()
                .context("initialize API auth")?
        } else {
            None
        };
        Ok(Background {
            registry: self,
            socket,
            auth,
        })
    }
}

async fn load(job: Job, force: bool) -> Result<()> {
    let mut writer = job.lock_owned().await;
    tokio::task::spawn_blocking(move || writer(force)).await?
}

fn mount_root(tag: &str) -> String {
    if tag.ends_with('/') {
        tag.to_owned()
    } else {
        format!("{tag}/")
    }
}

// Match net/url's path escaping. Literal slashes delimit nested tags.
pub(crate) fn tag_path(s: &str) -> String {
    const PATH: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'_')
        .remove(b'.')
        .remove(b'~')
        .remove(b'$')
        .remove(b'&')
        .remove(b'+')
        .remove(b',')
        .remove(b'/')
        .remove(b':')
        .remove(b';')
        .remove(b'=')
        .remove(b'@');
    percent_encoding::utf8_percent_encode(s, PATH).to_string()
}

pub(crate) async fn manual(job: Job) -> Response {
    match load(job, true).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => {
            diagnostic!("failed to reload rules: {e:#}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                [("x-content-type-options", "nosniff")],
                "failed to reload rules\n",
            )
                .into_response()
        }
    }
}

fn plugin_routes(
    caches: crate::cache::api::Caches,
    reverse: crate::cache::api::ReverseRoutes,
    manual_jobs: HashMap<String, Job>,
    directory: Option<bytes::Bytes>,
) -> Router {
    use axum::middleware::{Next, from_fn};
    let plugins = crate::cache::api::router(caches, reverse, manual_jobs);
    let Some(directory) = directory else {
        return plugins;
    };
    plugins.layer(from_fn(move |req: Request, next: Next| {
        let entries = directory.clone();
        async move {
            if req.uri().path().starts_with("/debug/") {
                return next.run(req).await;
            }
            let method = req.method().clone();
            let uri = req.uri().clone();
            let response = next.run(req).await;
            match response.status() {
                StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED => {
                    invalid_request(&method, &uri, entries)
                }
                _ => response,
            }
        }
    }))
}

pub struct Background {
    registry: Registry,
    socket: Option<TcpListener>,
    auth: Option<Arc<crate::auth::Auth>>,
}

fn build_api_router(
    registry: Registry,
    workers: crate::metrics::Workers,
    local: bool,
    directory: bytes::Bytes,
    profile: Option<Profile>,
    auth: Option<Arc<crate::auth::Auth>>,
) -> Router {
    let scraper = Arc::new(crate::metrics::Scraper::new(
        registry.metrics,
        registry.caches.clone(),
        workers.clone(),
    ));
    let mut router = if auth.is_some() {
        Router::new().route(
            "/",
            axum::routing::get(|| async {
                (
                    StatusCode::FOUND,
                    [(axum::http::header::LOCATION, "/status/")],
                )
            }),
        )
    } else {
        help_routes(directory.clone(), local && registry.status.is_none())
    }
    .route(
        "/metrics",
        axum::routing::get(move |headers| scraper.scrape(headers)),
    );
    if let Some(status) = registry.status {
        router = router.merge(status.build().router());
    }
    if auth.is_none() {
        router = router.merge(crate::auth::disabled_status_router());
        if local {
            router = local_method_help(router, directory.clone());
        }
    }
    let router = router
        .merge(crate::cache::api::admin_router(registry.caches.clone()))
        .fallback_service(plugin_routes(
            registry.caches,
            registry.reverse,
            registry.manual,
            (local && auth.is_none()).then_some(directory),
        ));
    #[cfg(all(target_os = "linux", target_has_atomic = "64"))]
    let router = if let Some(profile) = profile {
        router.merge(profile::router(workers, profile))
    } else {
        router
    };
    #[cfg(not(all(target_os = "linux", target_has_atomic = "64")))]
    let _ = profile;
    if let Some(auth) = auth {
        router
            .merge(auth.clone().router())
            .layer(axum::middleware::from_fn_with_state(
                auth,
                crate::auth::enforce,
            ))
    } else {
        router
    }
}

impl Background {
    pub fn local_addr(&self) -> std::io::Result<Option<SocketAddr>> {
        self.socket
            .as_ref()
            .map(TcpListener::local_addr)
            .transpose()
    }

    pub fn start(
        mut self,
        tasks: &mut JoinSet<std::io::Result<()>>,
        workers: crate::metrics::Workers,
    ) -> std::io::Result<()> {
        let address = self.local_addr()?;
        let local = address.is_some_and(|addr| addr.ip().to_canonical().is_loopback());
        let profiling = profiling_enabled(address);
        let profile = profiling.then(Profile::configured);
        let directory = self
            .socket
            .as_ref()
            .map(|_| self.registry.directory(local, profile));
        let mut caches = std::mem::take(&mut self.registry.inline_caches);
        caches.extend(self.registry.caches.values().cloned());
        if !caches.is_empty() {
            tasks.spawn(crate::cache::cleanup(caches));
        }
        let selectors = std::mem::take(&mut self.registry.selectors);
        if !selectors.is_empty() {
            tasks.spawn(crate::selector::cleanup(selectors));
        }
        for reverse in self.registry.reverse.values() {
            tasks.spawn(reverse.clone().cleanup());
        }
        for limiter in std::mem::take(&mut self.registry.limiters).into_values() {
            tasks.spawn(limiter.cleanup());
        }
        for (tag, period, job) in std::mem::take(&mut self.registry.timers) {
            tasks.spawn(async move {
                let mut ticks = tokio::time::interval(period);
                ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                ticks.tick().await;
                loop {
                    ticks.tick().await;
                    if let Err(e) = load(job.clone(), false).await {
                        diagnostic!("failed to reload {tag}: {e:#}");
                    }
                }
            });
        }
        if let (Some(socket), Some(directory)) = (self.socket, directory) {
            let listener = tokio::net::TcpListener::from_std(socket)?;
            let router =
                build_api_router(self.registry, workers, local, directory, profile, self.auth);
            tasks.spawn(async move {
                axum::serve(
                    listener,
                    router.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::thread;

    #[test]
    fn retire_old_rules_off_the_reader_thread() {
        struct Tracked(mpsc::Sender<thread::ThreadId>);
        impl Drop for Tracked {
            fn drop(&mut self) {
                let _ = self.0.send(thread::current().id());
            }
        }
        let (tx, rx) = mpsc::channel();
        let mut reg = Registry::default();
        let snapshot = reg
            .register(
                "set",
                Options {
                    auto: false,
                    manual: true,
                    seconds: 0,
                },
                vec![env!("CARGO_MANIFEST_DIR").to_string() + "/Cargo.toml"],
                move || Ok(Tracked(tx.clone())),
            )
            .unwrap();
        let job = reg.manual.remove("set").unwrap();
        let writer = snapshot.with(|old| {
            let writer = thread::spawn(move || job.blocking_lock()(true).unwrap());
            let start = std::time::Instant::now();
            while snapshot.with(|current| std::ptr::eq(current, old)) {
                assert!(start.elapsed() < Duration::from_secs(5));
                thread::yield_now();
            }
            writer
        });
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            writer.thread().id()
        );
        writer.join().unwrap();
    }

    #[test]
    fn file_change_during_load_preserves_previous_and_retries() {
        let path = std::env::temp_dir().join(format!("mosdns-rule-{}", rand::random::<u64>()));
        fs::write(&path, "old").unwrap();
        let source = path.clone();
        let mut reg = Registry::default();
        let snapshot = reg
            .register(
                "set",
                Options {
                    auto: true,
                    manual: true,
                    seconds: 0,
                },
                vec![path.to_str().unwrap().to_owned()],
                move || {
                    let text = fs::read_to_string(&source)?;
                    if text == "partial" {
                        fs::write(&source, "complete")?;
                    }
                    Ok(text)
                },
            )
            .unwrap();
        let job = reg.manual.get("set").unwrap();
        fs::write(&path, "partial").unwrap();
        assert!(job.blocking_lock()(true).is_err());
        snapshot.with(|s| assert_eq!(s, "old"));
        reg.timers[0].2.blocking_lock()(false).unwrap();
        snapshot.with(|s| assert_eq!(s, "complete"));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn directory_hides_remote_tags_and_escapes_special_characters() {
        let mut registry = Registry::default();
        for name in ["private name\\%%?", "a#b\n"] {
            let job: Job = Arc::new(Mutex::new(Box::new(|_| Ok(()))));
            registry.manual.insert(name.to_owned(), job);
        }
        let public = registry.directory(false, None);
        let public = std::str::from_utf8(&public).unwrap();
        assert!(!public.contains("private"));
        assert_eq!(public.matches("POST /plugins/{tag}/reload").count(), 1);
        let local = registry.directory(true, None);
        let local = std::str::from_utf8(&local).unwrap();
        assert!(local.contains("POST /plugins/private%20name%5C%25%25%3F/reload"));
        assert!(local.contains("POST /plugins/a%23b%0A/reload"));
    }

    #[tokio::test]
    async fn nonlocal_directory_does_not_handle_disabled_status_paths() {
        use axum::{body::Body, http::Request};
        use tower_service::Service;

        let registry = Registry::default();
        let mut router = help_routes(registry.directory(false, None), false);
        for path in STATUS_GET.iter().copied().chain(["/status/trace", "/"]) {
            let method = if path == "/status/trace" {
                "POST"
            } else {
                "GET"
            };
            let request = Request::builder()
                .method(method)
                .uri(path)
                .body(Body::empty())
                .unwrap();
            let response = router.call(request).await.unwrap();
            let expected = if path == "/" {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            };
            assert_eq!(response.status(), expected, "{path}");
        }
    }

    #[tokio::test]
    async fn remote_plugin_errors_stay_errors() {
        use axum::body::Body;
        use tower_service::Service;
        let mut registry = Registry::default();
        registry.manual.insert(
            "team/set".into(),
            Arc::new(Mutex::new(Box::new(|_| panic!("unexpected reload")))),
        );
        let mut router = plugin_routes(registry.caches, registry.reverse, registry.manual, None);
        for (method, path, expected) in [
            (
                "GET",
                "/plugins/team/set/reload",
                StatusCode::METHOD_NOT_ALLOWED,
            ),
            ("POST", "/plugins/team%2Fset/reload", StatusCode::NOT_FOUND),
            ("POST", "/plugins/unknown/reload", StatusCode::NOT_FOUND),
            ("GET", "/missing", StatusCode::NOT_FOUND),
        ] {
            let request = Request::builder()
                .method(method)
                .uri(path)
                .body(Body::empty())
                .unwrap();
            let response = router.call(request).await.unwrap();
            assert_eq!(response.status(), expected, "{path}");
        }
    }

    #[test]
    fn wildcard_api_keeps_ipv4_and_exclusive_port() {
        use std::net::TcpStream;
        let api = Api {
            http: "0.0.0.0:0".into(),
            ..Default::default()
        };
        let background = Registry::new(&api).unwrap().bind(api).unwrap();
        let addr = background.local_addr().unwrap().unwrap();
        let listener = background.socket.unwrap();
        // No handlers run on this socket.
        assert!(!socket2::SockRef::from(&listener).reuse_port().unwrap());
        TcpStream::connect(("127.0.0.1", addr.port())).unwrap();
        if addr.is_ipv6() {
            assert!(!socket2::SockRef::from(&listener).only_v6().unwrap());
        }
    }

    #[test]
    fn respect_implicit_loopback_status() {
        for addr in [
            "localhost:8080",
            "127.0.0.1:http",
            "[::1%lo]:0",
            "[localhost]:",
            "127.0.0.2:8080",
            "[::1]:8080",
            "[::ffff:127.0.0.1]:8080",
        ] {
            let mut api = Api {
                http: addr.into(),
                ..Default::default()
            };
            assert!(api.status_builder().unwrap().is_some());
            api.status = Some(false);
            assert!(api.status_builder().unwrap().is_none());
        }
        let mut public = Api {
            http: "0.0.0.0:8080".into(),
            ..Default::default()
        };
        assert!(public.status_builder().unwrap().is_none());
        public.status = Some(true);
        assert!(public.status_builder().unwrap().is_some());
        for addr in [
            "LOCALHOST:8080",
            "localhost.example:http",
            ":0",
            "[::]:http",
        ] {
            let api = Api {
                http: addr.into(),
                ..Default::default()
            };
            assert!(api.status_builder().unwrap().is_none());
        }
        for addr in ["localhost", "127.0.0.1:99999", "[::1]:bad?", "@abstract"] {
            assert!(
                Api {
                    http: addr.into(),
                    ..Default::default()
                }
                .status_builder()
                .is_err()
            );
        }
    }

    #[tokio::test]
    async fn disabled_auth_preserves_directory_and_exposes_disabled_status() {
        use axum::{
            body::{Body, to_bytes},
            http::Request,
        };
        use tower_service::Service;

        let api = Api {
            http: "127.0.0.1:0".into(),
            ..Default::default()
        };
        let mut registry = Registry::new(&api).unwrap();
        registry
            .manual
            .insert("set".into(), Arc::new(Mutex::new(Box::new(|_| Ok(())))));
        let bg = registry.bind(api).unwrap();
        assert!(bg.auth.is_none());
        let dir = bg.registry.directory(true, None);
        let dir_str = std::str::from_utf8(&dir).unwrap();
        assert!(!dir_str.contains("/api/auth"));

        let mut router = build_api_router(bg.registry, Arc::from([]), true, dir, None, bg.auth);

        let root = router
            .call(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(root.status(), StatusCode::OK);
        let root_body = to_bytes(root.into_body(), 64 * 1024).await.unwrap();
        let root_text = std::str::from_utf8(&root_body).unwrap();
        assert!(root_text.starts_with("Invalid request GET /\n\nAvailable api urls:\n"));
        assert!(!root_text.contains("/api/auth"));

        let auth_status = router
            .call(
                Request::builder()
                    .uri("/api/auth/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auth_status.status(), StatusCode::OK);
        let status_body = to_bytes(auth_status.into_body(), 64 * 1024).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&status_body).unwrap();
        assert_eq!(v["enabled"], false);
        assert_eq!(v["authenticated"], true);

        let graph = router
            .call(
                Request::builder()
                    .uri("/status/graph")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(graph.status(), StatusCode::OK);

        let reload = router
            .call(
                Request::builder()
                    .method(Method::POST)
                    .uri("/plugins/set/reload")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reload.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn enabled_auth_protects_full_router_and_redirects_root() {
        use axum::{
            body::Body,
            http::{Request, header},
        };
        use tower_service::Service;

        let dir = tempfile::tempdir().unwrap();
        let auth_path = dir.path().join("auth.json");
        let yaml = format!(
            "http: 127.0.0.1:0\ntoken: top-admin-token\nauth:\n  enabled: true\n  file: {}\n  tokens:\n    - name: readonly\n      token: reader-token\n      scope: read\n",
            auth_path.display()
        );
        let api: Api = serde_yaml_ng::from_str(&yaml).unwrap();
        let mut registry = Registry::new(&api).unwrap();
        registry
            .manual
            .insert("set".into(), Arc::new(Mutex::new(Box::new(|_| Ok(())))));
        let bg = registry.bind(api).unwrap();
        assert!(bg.auth.is_some());
        let directory = bg.registry.directory(true, None);
        let mut router =
            build_api_router(bg.registry, Arc::from([]), true, directory, None, bg.auth);

        let root = router
            .call(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(root.status(), StatusCode::FOUND);
        assert_eq!(root.headers().get(header::LOCATION).unwrap(), "/status/");

        let status_page = router
            .call(
                Request::builder()
                    .uri("/status/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(status_page.status(), StatusCode::OK);

        let auth_js = router
            .call(
                Request::builder()
                    .uri("/status/auth.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auth_js.status(), StatusCode::OK);
        assert_eq!(
            auth_js.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/javascript; charset=utf-8"
        );

        let metrics = router
            .call(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(metrics.status(), StatusCode::OK);

        let graph_unauth = router
            .call(
                Request::builder()
                    .uri("/status/graph")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(graph_unauth.status(), StatusCode::UNAUTHORIZED);

        let graph_reader = router
            .call(
                Request::builder()
                    .uri("/status/graph")
                    .header(header::AUTHORIZATION, "Bearer reader-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(graph_reader.status(), StatusCode::OK);

        let reload_reader = router
            .call(
                Request::builder()
                    .method(Method::POST)
                    .uri("/plugins/set/reload")
                    .header("x-api-token", "reader-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reload_reader.status(), StatusCode::FORBIDDEN);

        let reload_admin = router
            .call(
                Request::builder()
                    .method(Method::POST)
                    .uri("/plugins/set/reload")
                    .header(header::AUTHORIZATION, "Bearer top-admin-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reload_admin.status(), StatusCode::NO_CONTENT);
    }
}

//! Build on blocking threads and publish complete, immutable rule sets.
//! Only writers serialize. Ordinary static sets don't need a read guard.
use anyhow::{Context, Result, ensure};
use arc_swap::ArcSwap;
use axum::{
    Router,
    extract::{Path, State},
    http::StatusCode,
    routing::post,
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

type Job = Arc<Mutex<Box<dyn FnMut(bool) -> Result<()> + Send>>>;
type Routes = Arc<HashMap<String, Job>>;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Api {
    http: String,
    status: Option<bool>,
    status_details: bool,
}

impl Api {
    pub fn status_builder(&self) -> Result<Option<crate::status::Builder>> {
        if !self.http.is_empty() {
            let local = if let Ok(addr) = self.http.parse::<SocketAddr>() {
                addr.ip().to_canonical().is_loopback()
            } else {
                let (host, port) = self.http.rsplit_once(':').context("missing API port")?;
                ensure!(
                    !host.contains([':', '[', ']', '/']) && !host.contains(char::is_whitespace),
                    "invalid API host"
                );
                port.parse::<u16>().context("invalid API port")?;
                host == "localhost"
            };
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

impl Registry {
    pub fn new(api: &Api) -> Result<Self> {
        Ok(Self {
            status: api.status_builder()?,
            ..Self::default()
        })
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
            ensure!(
                !tag.is_empty() && !tag.contains('/'),
                "manual reload needs a URL segment tag"
            );
            self.manual.insert(tag.to_owned(), job.clone());
        }
        if opts.auto {
            let seconds = if opts.seconds == 0 { 60 } else { opts.seconds };
            self.timers
                .push((tag.to_owned(), Duration::from_secs(seconds), job));
        }
        Ok(snapshot)
    }

    pub fn bind(self, api: Api) -> Result<Background> {
        let socket = if api.http.is_empty() {
            if !self.manual.is_empty() {
                diagnostic!("manual_reload requires api.http to expose the reload endpoint");
            }
            None
        } else {
            let addr = if api.http.starts_with(':') {
                format!("[::]{}", api.http)
            } else {
                api.http
            };
            let listener = TcpListener::bind(&addr).with_context(|| format!("bind API {addr}"))?;
            listener.set_nonblocking(true)?;
            Some(listener)
        };
        Ok(Background {
            registry: self,
            socket,
        })
    }
}

async fn load(job: Job, force: bool) -> Result<()> {
    let mut writer = job.lock_owned().await;
    tokio::task::spawn_blocking(move || writer(force)).await?
}

async fn manual(Path(tag): Path<String>, State(jobs): State<Routes>) -> (StatusCode, &'static str) {
    let Some(job) = jobs.get(&tag) else {
        return (StatusCode::NOT_FOUND, "");
    };
    match load(job.clone(), true).await {
        Ok(()) => (StatusCode::NO_CONTENT, ""),
        Err(e) => {
            diagnostic!("failed to reload {tag}: {e:#}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to reload rules\n",
            )
        }
    }
}

pub struct Background {
    registry: Registry,
    socket: Option<TcpListener>,
}

impl Background {
    pub fn start(self, tasks: &mut JoinSet<std::io::Result<()>>) -> std::io::Result<()> {
        let mut caches = self.registry.inline_caches;
        caches.extend(self.registry.caches.values().cloned());
        if !caches.is_empty() {
            tasks.spawn(crate::cache::cleanup(caches));
        }
        if !self.registry.selectors.is_empty() {
            tasks.spawn(crate::selector::cleanup(self.registry.selectors));
        }
        for reverse in self.registry.reverse.values() {
            tasks.spawn(reverse.clone().cleanup());
        }
        for limiter in self.registry.limiters.into_values() {
            tasks.spawn(limiter.cleanup());
        }
        for (tag, period, job) in self.registry.timers {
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
        if let Some(socket) = self.socket {
            let listener = tokio::net::TcpListener::from_std(socket)?;
            let scraper = Arc::new(crate::metrics::Scraper::new(
                self.registry.metrics,
                self.registry.caches.clone(),
            ));
            let router = Router::new()
                .route("/metrics", axum::routing::get(move || scraper.scrape()))
                .route("/plugins/{tag}/reload", post(manual))
                .with_state(Arc::new(self.registry.manual))
                .fallback_service(crate::cache::api::router(
                    self.registry.caches,
                    self.registry.reverse,
                ));
            let router = if let Some(status) = self.registry.status {
                router.merge(status.build().router())
            } else {
                router
            };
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
    fn respect_implicit_loopback_status() {
        for addr in [
            "localhost:8080",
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
        for addr in ["localhost", "127.0.0.1:99999", "[::1]:bad"] {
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
}

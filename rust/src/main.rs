#![forbid(unsafe_code)]

#[cfg(all(
    feature = "heap-profile",
    target_os = "linux",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Diagnostics should never abort service or prevent buffered log shutdown.
macro_rules! diagnostic {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), $($arg)*);
    }};
}

mod auth;
mod cache;
mod case;
mod cli;
mod cname;
mod config;
#[cfg(all(
    feature = "lock-profile",
    target_os = "linux",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod contention;
#[cfg(not(all(
    feature = "lock-profile",
    target_os = "linux",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
mod contention {
    pub use std::sync::Mutex;
}
mod dial;
mod edns;
mod engine;
mod forward;
mod geo;
mod go_sort;
mod hosts;
mod http;
mod limiter;
mod local_time;
mod logging;
mod marks;
mod metrics;
mod netfilter;
mod pipeline;
mod pool;
mod probe;
mod proto;
mod quic;
mod records;
mod redirect;
mod regexp;
mod reload;
mod reverse;
mod scalar;
mod secure;
mod selector;
mod sets;
mod sni;
mod status;
mod string_exp;
mod tcp;
#[cfg(all(
    target_os = "linux",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod thread_profile;
#[cfg(not(all(
    target_os = "linux",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
mod thread_profile {
    pub fn enable() {}
    pub fn prepare(_: &'static str) -> Option<usize> {
        None
    }
    pub fn started(_: Option<usize>) {}
    pub fn configure(_: &mut tokio::runtime::Builder) {}
}
mod udp;
mod wire;
mod zone;

use anyhow::{Context, Result, bail, ensure};
use logging::Level;
use std::{env, os::unix::process::CommandExt, path::PathBuf, process::Command};

use config::Address;
enum Bound {
    Unix(std::os::unix::net::UnixListener),
    Quic(std::net::UdpSocket),
    Udp(std::net::UdpSocket),
    Tcp(std::net::TcpListener),
}

fn run(plan: config::Plan, workers: usize, options: &cli::Options, file: &str) -> Result<()> {
    let logger = plan.logger;
    let servers = plan.servers;
    // A QUIC endpoint owns its connection IDs and handles migration on
    // one socket. Do not distribute its packets across SO_REUSEPORT sockets.
    let single_socket =
        |s: &config::Listener| s.quic.is_some() || matches!(s.addr, Address::Abstract(_));
    let workers = if servers.iter().all(|s| single_socket(s)) {
        1
    } else {
        workers
    };
    // Check the bound address before starting the optional log writer.
    // Still open the configured logger to report a bind failure.
    let binding = plan
        .registry
        .bind(plan.api)
        .and_then(|bg| Ok((bg.local_addr()?, bg)));
    if binding
        .as_ref()
        .is_ok_and(|(addr, _)| reload::profiling_enabled(*addr))
    {
        thread_profile::enable();
    }
    logger.start().context("open log file")?;
    let (api_addr, background) = binding?;
    let mut background = Some(background);
    let mut protocols = Vec::new();
    if servers.iter().any(|s| s.tcp.is_none() && s.quic.is_none()) {
        protocols.push("UDP");
    }
    if servers.iter().any(|s| s.tcp.is_some()) {
        protocols.push("TCP");
    }
    if servers.iter().any(|s| s.quic.is_some()) {
        protocols.push("QUIC");
    }
    if protocols.is_empty() {
        protocols.push(if api_addr.is_some() {
            "API"
        } else {
            "background"
        });
    }
    let protocol = protocols.join("/");
    let mut bound = std::collections::HashSet::new();
    let mut actual = servers
        .iter()
        .map(|s| {
            s.addr
                .resolve(s.tcp.is_some())
                .with_context(|| format!("resolve listener {}", s.addr))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut groups = Vec::new();
    for worker in 0..workers {
        let mut group = Vec::new();
        for (s, endpoint) in servers.iter().zip(&mut actual) {
            if single_socket(s) && worker != 0 {
                continue;
            }
            let socket = match (&s.addr, *endpoint) {
                (Address::Abstract(name), _) => tcp::bind_unix(name).map(Bound::Unix),
                (_, Some(addr)) if s.quic.is_some() => quic::bind(addr).map(Bound::Quic),
                (_, Some(addr)) if s.tcp.is_some() => tcp::bind(addr, true).map(Bound::Tcp),
                (_, Some(addr)) => udp::bind(addr).map(Bound::Udp),
                _ => unreachable!("resolved Internet listener"),
            }
            .with_context(|| format!("bind {}", s.addr))?;
            let local = match &socket {
                Bound::Unix(_) => None,
                Bound::Udp(sock) | Bound::Quic(sock) => Some(sock.local_addr()?),
                Bound::Tcp(sock) => Some(sock.local_addr()?),
            };
            if worker == 0 {
                // Reuse the kernel-selected port on all subsequent workers.
                *endpoint = local;
                if let Some(addr) = local {
                    ensure!(
                        bound.insert((s.tcp.is_some(), addr)),
                        "duplicate listener {addr}"
                    );
                }
            } else {
                ensure!(
                    local == *endpoint,
                    "inconsistent listener address for worker {worker}"
                );
            }
            group.push((socket, s.clone()));
        }
        groups.push(group);
    }
    let udp_instances = groups
        .iter()
        .flatten()
        .filter(|(socket, _)| matches!(socket, Bound::Udp(_)))
        .count();
    let snapshots = plan.snapshots;
    for cache in &snapshots {
        if let Err(e) = cache.restore() {
            logger.event(
                Level::Error,
                "",
                "failed to load cache dump",
                || serde_json::json!({"error":format!("{e:#}")}),
            );
        }
    }
    let mut periodic = Some(snapshots.clone());
    let (stop, _) = tokio::sync::watch::channel(None::<&str>);
    let (tx, rx) = std::sync::mpsc::channel();
    let (ready, started) = std::sync::mpsc::channel();
    let metrics: metrics::Workers = (0..workers).map(|_| std::sync::OnceLock::new()).collect();
    for (index, group) in groups.into_iter().enumerate() {
        let metrics = metrics.clone();
        let ready = ready.clone();
        let background = background.take();
        let handle_signals = background.is_some();
        let periodic = periodic.take().unwrap_or_default();
        let shutdown = stop.clone();
        let mut stopped = stop.subscribe();
        let tx = tx.clone();
        let site = thread_profile::prepare("worker");
        std::thread::spawn(move || {
            thread_profile::started(site);
            // A panic terminates the server. No worker state is resumed.
            let result =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
                    let mut builder = tokio::runtime::Builder::new_current_thread();
                    thread_profile::configure(&mut builder);
                    let rt = builder.enable_all().build()?;
                    metrics[index].get_or_init(|| rt.handle().clone());
                    rt.block_on(async move {
                        let mut listeners = tokio::task::JoinSet::new();
                        if let Some(background) = background {
                            background.start(&mut listeners, metrics)?;
                        }
                        for (socket, s) in group {
                            match socket {
                                Bound::Quic(socket) => listeners.spawn(quic::serve(socket, s)),
                                Bound::Udp(socket) => {
                                    listeners.spawn(udp::serve(socket, s, udp_instances))
                                }
                                Bound::Unix(socket) => listeners.spawn(tcp::serve_unix(socket, s)),
                                Bound::Tcp(socket) => listeners.spawn(tcp::serve(socket, s)),
                            };
                        }
                        if handle_signals {
                            use tokio::signal::unix::{SignalKind, signal};
                            let mut term = signal(SignalKind::terminate())?;
                            let mut interrupt = signal(SignalKind::interrupt())?;
                            for cache in periodic {
                                listeners.spawn(cache.periodic());
                            }
                            listeners.spawn(async move {
                                let signal = tokio::select! {
                                    _ = term.recv() => "terminated",
                                    _ = interrupt.recv() => "interrupt",
                                };
                                shutdown.send_replace(Some(signal));
                                std::future::pending().await
                            });
                        }
                        ready.send(())?;
                        drop(ready);
                        tokio::select! {
                            _ = stopped.wait_for(Option::is_some) => Ok(()),
                            result = listeners.join_next() => {
                                result.unwrap()??;
                                bail!("DNS listener stopped")
                            }
                        }
                    })
                }));
            let _ = tx.send(result.unwrap_or_else(|_| Err(anyhow::anyhow!("worker panicked"))));
        });
    }
    drop(tx);
    drop(ready);
    for _ in 0..workers {
        if started.recv().is_err() {
            return rx.recv()?;
        }
    }
    let api_bound = api_addr.map(|addr| addr.to_string());
    if let (Some(bound), Some(configured)) = (&api_bound, &plan.api_log_addr)
        && bound != configured
        && logger.enabled(Level::Info)
    {
        diagnostic!("mosdns-rust native {protocol}, {workers} workers, api bound {bound}");
    } else {
        diagnostic!("mosdns-rust native {protocol}, {workers} workers");
    }
    let closing = logger.startup(&options.dir, file, plan.startup, &servers, actual);
    if let Some(bound) = api_bound {
        logger.event(
            Level::Info,
            "",
            "starting api http server",
            || serde_json::json!({"addr":plan.api_log_addr.unwrap_or(bound)}),
        );
    }
    // Wait for all workers and in-progress periodic writes before saving.
    for _ in 0..workers {
        rx.recv()??;
    }
    if !options.as_service
        && let Some(signal) = *stop.borrow()
    {
        logger.event(
            Level::Warn,
            "",
            "signal received",
            || serde_json::json!({"signal":signal}),
        );
    }
    logger.event(Level::Info, "", "starting shutdown sequences", || {
        serde_json::json!({})
    });
    for tag in closing {
        logger.event(
            Level::Info,
            "",
            "closing plugin",
            || serde_json::json!({"tag":tag}),
        );
    }
    drop(servers);
    let mut failed = 0;
    for cache in snapshots {
        if let Err(e) = cache.save() {
            failed += 1;
            diagnostic!("failed to save {}: {e:#}", cache.path().unwrap().display());
        }
    }
    logger.event(Level::Info, "", "all plugins were closed", || {
        serde_json::json!({})
    });
    ensure!(failed == 0, "failed to save {failed} caches at shutdown");
    Ok(())
}

fn main() -> Result<std::process::ExitCode> {
    use std::process::ExitCode;
    let args: Vec<_> = env::args().skip(1).collect();
    let options = match cli::parse(&args) {
        Ok(Some(options)) => options,
        Ok(None) => return Ok(ExitCode::SUCCESS),
        Err(err) => {
            let Some(message) = cli::config_diagnostic(&args, &err) else {
                return Err(err);
            };
            diagnostic!("{message}");
            return Ok(ExitCode::FAILURE);
        }
    };
    let original = env::current_dir()?;
    if !options.dir.is_empty() {
        env::set_current_dir(&options.dir).context("change working directory")?;
    }
    let config = cli::config_path(&options.file);
    let servers = match config::load(config, options.check) {
        Ok(v) => v,
        Err(e) => {
            let Some(go) = env::var_os("MOSDNS_GO") else {
                return Err(e.context("native configuration rejected; set MOSDNS_GO to the original Go executable for full-config fallback"));
            };
            let path = PathBuf::from(go);
            ensure!(
                path.is_absolute() && path.canonicalize()? != env::current_exe()?.canonicalize()?,
                "MOSDNS_GO must be an absolute path to the Go binary"
            );
            diagnostic!(
                "native configuration rejected; executing full configuration with MOSDNS_GO"
            );
            return Err(Command::new(path)
                .current_dir(original)
                .args(args)
                .env_remove("MOSDNS_GO")
                .exec()
                .into());
        }
    };
    if options.check {
        println!("configuration OK");
        return Ok(ExitCode::SUCCESS);
    }
    let workers = if options.workers != 0 {
        options.workers
    } else {
        match env::var("MOSDNS_WORKERS") {
            Ok(s) => s.parse()?,
            Err(_) => std::thread::available_parallelism()?.get().min(32),
        }
    };
    ensure!(
        (1..=256).contains(&workers),
        "MOSDNS_WORKERS must be in 1..256"
    );
    let logger = servers.logger.clone();
    let file = if options.file.is_empty() {
        env::current_dir()?
            .join(config)
            .to_string_lossy()
            .into_owned()
    } else {
        config.to_owned()
    };
    let result = run(servers, workers, &options, &file);
    if let Err(e) = &result {
        logger.event(
            Level::Error,
            "",
            "server stopped",
            || serde_json::json!({"error": format!("{e:#}")}),
        );
    }
    let closed = logger.close();
    result?;
    closed?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests;

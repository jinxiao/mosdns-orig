#![forbid(unsafe_code)]
mod cache;
mod config;
mod engine;
mod forward;
mod geo;
mod hosts;
mod http;
mod pipeline;
mod pool;
mod records;
mod reload;
mod secure;
mod sets;
mod sni;
mod string_exp;
mod tcp;
mod udp;
mod wire;

use anyhow::{Context, Result, bail, ensure};
use std::{env, fs, os::unix::process::CommandExt, path::PathBuf, process::Command};

enum Bound {
    Udp(std::net::UdpSocket),
    Tcp(std::net::TcpListener),
}

fn run(plan: config::Plan, workers: usize) -> Result<()> {
    let servers = plan.servers;
    let mut background = Some(plan.registry.bind(plan.api)?);
    let protocol = match (
        servers.iter().any(|s| s.tcp.is_none()),
        servers.iter().any(|s| s.tcp.is_some()),
    ) {
        (true, true) => "UDP/TCP",
        (true, false) => "UDP",
        _ => "TCP",
    };
    let mut groups = Vec::new();
    for _ in 0..workers {
        let mut group = Vec::new();
        for s in &servers {
            group.push((
                if s.tcp.is_some() {
                    tcp::bind(s.addr).map(Bound::Tcp)
                } else {
                    udp::bind(s.addr).map(Bound::Udp)
                }
                .with_context(|| format!("bind {}", s.addr))?,
                s.clone(),
            ));
        }
        groups.push(group);
    }
    let snapshots = plan.snapshots;
    for cache in &snapshots {
        if let Err(e) = cache.restore() {
            eprintln!("failed to load cache dump: {e:#}");
        }
    }
    let mut periodic = Some(snapshots.clone());
    let (stop, _) = tokio::sync::watch::channel(false);
    let (tx, rx) = std::sync::mpsc::channel();
    let (ready, started) = std::sync::mpsc::channel();
    for group in groups {
        let ready = ready.clone();
        let background = background.take();
        let periodic = periodic.take().unwrap_or_default();
        let shutdown = stop.clone();
        let mut stopped = stop.subscribe();
        let tx = tx.clone();
        std::thread::spawn(move || {
            // A panic terminates the server. No worker state is resumed.
            let result =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?;
                    rt.block_on(async move {
                        let mut listeners = tokio::task::JoinSet::new();
                        if let Some(background) = background {
                            background.start(&mut listeners)?;
                        }
                        for (socket, s) in group {
                            match socket {
                                Bound::Udp(socket) => listeners.spawn(udp::serve(socket, s)),
                                Bound::Tcp(socket) => listeners.spawn(tcp::serve(socket, s)),
                            };
                        }
                        if !periodic.is_empty() {
                            use tokio::signal::unix::{SignalKind, signal};
                            let mut term = signal(SignalKind::terminate())?;
                            let mut interrupt = signal(SignalKind::interrupt())?;
                            for cache in periodic {
                                listeners.spawn(cache.periodic());
                            }
                            listeners.spawn(async move {
                                tokio::select! {
                                    _ = term.recv() => (),
                                    _ = interrupt.recv() => (),
                                }
                                shutdown.send_replace(true);
                                std::future::pending().await
                            });
                        }
                        ready.send(())?;
                        drop(ready);
                        tokio::select! {
                            _ = stopped.wait_for(|stopping| *stopping) => Ok(()),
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
    eprintln!("mosdns-rust native {protocol}, {workers} workers");
    // Wait for all workers and in-progress periodic writes before saving.
    for _ in 0..workers {
        rx.recv()??;
    }
    let mut failed = 0;
    for cache in snapshots {
        if let Err(e) = cache.save() {
            failed += 1;
            eprintln!("failed to save {}: {e:#}", cache.path().unwrap().display());
        }
    }
    ensure!(failed == 0, "failed to save {failed} caches at shutdown");
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let (check, rest) = match args.as_slice() {
        [cmd, rest @ ..] if cmd == "start" => (false, rest),
        [cmd, sub, rest @ ..] if cmd == "config" && sub == "check" => (true, rest),
        [cmd] if cmd == "version" => {
            println!("mosdns-rust {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        _ => bail!("usage: mosdns-rust start|config check [-c config.yaml]"),
    };
    let file = match rest {
        [] => "config.yaml",
        [flag, name] if flag == "-c" || flag == "--config" => name,
        _ => bail!("expected -c config.yaml"),
    };
    let yaml = fs::read_to_string(file).context("read config")?;
    let servers = match config::compile(&yaml) {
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
            eprintln!("native configuration rejected; executing full configuration with MOSDNS_GO");
            return Err(Command::new(path)
                .args(args)
                .env_remove("MOSDNS_GO")
                .exec()
                .into());
        }
    };
    let workers = match env::var("MOSDNS_WORKERS") {
        Ok(s) => s.parse()?,
        Err(_) => std::thread::available_parallelism()?.get().min(32),
    };
    ensure!(
        (1..=256).contains(&workers),
        "MOSDNS_WORKERS must be in 1..256"
    );
    if check {
        println!("configuration OK (native Rust)");
        return Ok(());
    }
    run(servers, workers)
}

#[cfg(test)]
mod tests;

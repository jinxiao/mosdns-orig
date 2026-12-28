//! Opt-in, loopback-only diagnostics. SIGPROF and ITIMER_PROF are process
//! resources. Hold the permit until the guard is dropped, even on disconnect.
#[cfg(feature = "heap-profile")]
mod allocs;
#[cfg(tokio_unstable)]
mod tasks;

use crate::metrics::Workers;
use axum::{
    Router,
    extract::{Request, State},
    http::{Method, StatusCode, Uri, header, uri::Authority},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::get,
};
use flate2::{Compression, write::GzEncoder};
use pprof::protos::{Function, Label, Line, Location, Message, Profile, Sample};
use std::{
    collections::HashMap,
    io::Write,
    net::IpAddr,
    sync::{Arc, RwLock, mpsc},
    time::Duration,
};
use tokio::sync::Semaphore;

type Symbols = Arc<RwLock<HashMap<usize, String>>>;
static AVAILABLE: Semaphore = Semaphore::const_new(1);

pub(super) fn router(workers: Workers, heap: bool) -> Router {
    let router = Router::new();
    #[cfg(tokio_unstable)]
    let router = router.route(
        "/debug/pprof/goroutine",
        get(tasks::snapshot).layer(axum::Extension(workers.clone())),
    );
    // Never interrupt jemalloc's stack sampling with a second profiler.
    let router = if heap {
        #[cfg(feature = "heap-profile")]
        let router = router
            .route("/debug/pprof/heap", get(|| heap_snapshot(false)))
            .route("/debug/pprof/allocs", get(|| heap_snapshot(true)));
        router
    } else {
        router
            .route("/debug/pprof/profile", get(cpu))
            .route("/debug/pprof/symbol", get(symbol))
    };
    router
        .route("/debug/pprof", get(move || index(heap)))
        .route("/debug/pprof/", get(move || index(heap)))
        .route(
            "/debug/pprof/trace",
            get(trace).layer(axum::Extension(workers)),
        )
        .route("/debug/pprof/cmdline", get(cmdline))
        .route_layer(middleware::from_fn(protect))
        .with_state(Symbols::default())
}

async fn protect(req: Request, next: Next) -> Response {
    if req.method() != Method::GET {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok()?.parse::<Authority>().ok());
    if !host.is_some_and(|h| {
        h.host() == "localhost"
            || h.host()
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.to_canonical().is_loopback())
    }) || !crate::status::same_origin(req.headers())
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut response = next.run(req).await;
    for (key, value) in [
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
        (
            "content-security-policy",
            "default-src 'none'; frame-ancestors 'none'",
        ),
    ] {
        response
            .headers_mut()
            .insert(key, header::HeaderValue::from_static(value));
    }
    response
}

async fn index(heap: bool) -> Html<String> {
    let profile = if heap {
        r#"<a href="/debug/pprof/heap">Live heap profile</a> · <a href="/debug/pprof/allocs">Cumulative allocations</a> (requires prof_accum:true)"#
    } else {
        r#"<a href="/debug/pprof/profile?seconds=30">CPU profile</a> (gzip pprof, 30 seconds) · <a href="/debug/pprof/symbol">Sampled symbols</a>"#
    };
    let tasks = if cfg!(tokio_unstable) {
        r#"<p><a href="/debug/pprof/goroutine">Tokio task profile</a> · <a href="/debug/pprof/goroutine?debug=2">Task stacks</a></p>"#
    } else {
        ""
    };
    Html(format!(
        r#"<!doctype html><title>mosdns-rust profiles</title>
<h1>mosdns-rust profiles</h1>
<p>{profile}</p>{tasks}
<p><a href="/debug/pprof/trace?seconds=1">Tokio worker trace</a> (Chrome trace JSON, 1 second)</p>
<p><a href="/debug/pprof/cmdline">Command line</a></p>"#
    ))
}

#[cfg(feature = "heap-profile")]
async fn heap_snapshot(cumulative: bool) -> Result<Response, StatusCode> {
    let ctl = jemalloc_pprof::PROF_CTL
        .as_ref()
        .ok_or(StatusCode::NOT_FOUND)?;
    let bytes = capture(move |_| {
        let file = ctl.blocking_lock().dump()?;
        allocs::dump(file, cumulative)
    })
    .await?;
    if bytes.is_empty() {
        return Ok((
            StatusCode::CONFLICT,
            "No cumulative samples. Enable prof_accum:true at startup.",
        )
            .into_response());
    }
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (
                header::CONTENT_DISPOSITION,
                if cumulative {
                    "attachment; filename=\"allocs.pb.gz\""
                } else {
                    "attachment; filename=\"heap.pb.gz\""
                },
            ),
        ],
        bytes,
    )
        .into_response())
}

async fn cmdline() -> Response {
    use std::os::unix::ffi::OsStringExt;
    let parts: Vec<_> = std::env::args_os().map(OsStringExt::into_vec).collect();
    (
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        parts.join(&0),
    )
        .into_response()
}

async fn symbol(State(symbols): State<Symbols>, uri: Uri) -> String {
    use std::fmt::Write;
    let mut body = String::from("num_symbols: 1\n");
    let symbols = symbols.read().unwrap_or_else(|e| e.into_inner());
    for pc in uri.query().unwrap_or_default().split('+').take(256) {
        let address = match pc.strip_prefix("0x") {
            Some(hex) => usize::from_str_radix(hex, 16),
            None => pc.parse(),
        };
        if let Ok(address) = address
            && let Some(name) = symbols.get(&address)
        {
            let _ = writeln!(body, "{address:#x} {name}");
        }
    }
    body
}

fn seconds(uri: &Uri) -> Option<&str> {
    uri.query()
        .unwrap_or_default()
        .split('&')
        .find_map(|pair| pair.strip_prefix("seconds="))
}

async fn capture(
    collect: impl FnOnce(mpsc::Receiver<()>) -> anyhow::Result<Vec<u8>> + Send + 'static,
) -> Result<Vec<u8>, StatusCode> {
    let permit = AVAILABLE.try_acquire().map_err(|_| StatusCode::CONFLICT)?;
    let (connected, cancel) = mpsc::channel::<()>();
    let job = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        collect(cancel)
    });
    let result = job.await.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    drop(connected);
    result.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn trace(
    axum::Extension(workers): axum::Extension<Workers>,
    uri: Uri,
) -> Result<Response, StatusCode> {
    let duration = seconds(&uri)
        .unwrap_or("1")
        .parse::<f64>()
        .ok()
        .filter(|&s| s > 0.0 && s <= 60.0)
        .map(Duration::from_secs_f64)
        .filter(|d| !d.is_zero())
        .ok_or(StatusCode::BAD_REQUEST)?;
    let bytes = capture(move |cancel| worker_trace(duration, cancel, workers)).await?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/json"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"trace.json\"",
            ),
        ],
        bytes,
    )
        .into_response())
}

// Chrome counter events expose measured scheduling activity without
// manufacturing task spans or installing hooks on every poll.
fn worker_trace(
    duration: Duration,
    cancel: mpsc::Receiver<()>,
    workers: Workers,
) -> anyhow::Result<Vec<u8>> {
    use std::time::Instant;
    let mut bytes = br#"{"traceEvents":["#.to_vec();
    let start = Instant::now();
    let pid = std::process::id();
    // Limit output to about 24k samples even with 256 workers.
    let period = Duration::from_millis(50).max(duration * workers.len() as u32 / 24000);
    let mut first = true;
    loop {
        let elapsed = start.elapsed();
        let ts = elapsed.as_micros();
        for (tid, slot) in workers.iter().enumerate() {
            let Some(handle) = slot.get() else { continue };
            let m = handle.metrics();
            for (name, value) in [
                ("alive_tasks", m.num_alive_tasks() as u128),
                ("global_queue_depth", m.global_queue_depth() as u128),
                ("busy_us", m.worker_total_busy_duration(0).as_micros()),
                ("parks", m.worker_park_count(0) as u128),
            ] {
                if !first {
                    bytes.push(b',');
                }
                first = false;
                write!(
                    bytes,
                    r#"{{"name":"worker {tid} {name}","cat":"tokio","ph":"C","pid":{pid},"tid":{tid},"ts":{ts},"args":{{"value":{value}}}}}"#
                )?;
            }
        }
        if elapsed >= duration {
            break;
        }
        let wait = period.min(duration - elapsed);
        if !matches!(
            cancel.recv_timeout(wait),
            Err(mpsc::RecvTimeoutError::Timeout)
        ) {
            return Ok(Vec::new());
        }
    }
    bytes.extend_from_slice(b"]}");
    Ok(bytes)
}

async fn cpu(State(symbols): State<Symbols>, uri: Uri) -> Result<Response, StatusCode> {
    let duration = seconds(&uri)
        .unwrap_or("30")
        .parse::<u64>()
        .ok()
        .filter(|s| (1..=60).contains(s))
        .map(Duration::from_secs)
        .ok_or(StatusCode::BAD_REQUEST)?;
    if !signal_available() {
        return Err(StatusCode::CONFLICT);
    }
    let bytes = capture(move |cancel| collect(duration, cancel, symbols)).await?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"profile\"",
            ),
        ],
        bytes,
    )
        .into_response())
}

fn collect(
    duration: Duration,
    cancel: mpsc::Receiver<()>,
    symbols: Symbols,
) -> anyhow::Result<Vec<u8>> {
    // Skip libraries where interrupting the unwinder or allocator can deadlock.
    let guard = pprof::ProfilerGuardBuilder::default()
        .frequency(100)
        .blocklist(&[
            "libc",
            "libgcc",
            "libpthread",
            "libunwind",
            "ld-linux",
            "vdso",
        ])
        .build()?;
    if !matches!(
        cancel.recv_timeout(duration),
        Err(mpsc::RecvTimeoutError::Timeout)
    ) {
        return Ok(Vec::new());
    }
    // Stop SIGPROF before symbol resolution, which takes allocator and
    // loader locks. Preserve real instruction addresses in stripped builds.
    let report = guard.report().build_unresolved()?;
    drop(guard);
    let (profile, names) = symbolize(report)?;
    *symbols.write().unwrap_or_else(|e| e.into_inner()) = names;
    let mut output = GzEncoder::new(Vec::new(), Compression::fast());
    output.write_all(&profile.encode_to_vec())?;
    Ok(output.finish()?)
}

// The binary reserves ITIMER_PROF when profiling is explicitly enabled.
// Do not replace a handler installed by a library. pprof-rs leaves SIGPROF
// ignored after the first sample so a pending signal cannot kill the server.
fn signal_available() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|data| {
            let mask = data.lines().find_map(|line| line.strip_prefix("SigCgt:"))?;
            u64::from_str_radix(mask.trim(), 16).ok()
        })
        .is_some_and(|bits| bits & (1 << (nix::libc::SIGPROF - 1)) == 0)
}

fn intern(table: &mut Vec<String>, ids: &mut HashMap<String, i64>, text: String) -> i64 {
    *ids.entry(text.clone()).or_insert_with(|| {
        table.push(text);
        table.len() as i64 - 1
    })
}

// pprof-rs normally coalesces locations by function name, losing the PC.
// Preserve one location per sampled instruction, including inline frames.
fn symbolize(report: pprof::UnresolvedReport) -> anyhow::Result<(Profile, HashMap<usize, String>)> {
    let mut profile = pprof::Report {
        timing: report.timing,
        data: Default::default(),
    }
    .pprof()?;
    let mut strings: HashMap<_, _> = profile
        .string_table
        .iter()
        .cloned()
        .enumerate()
        .map(|(id, s)| (s, id as i64))
        .collect();
    let mut text = |s| intern(&mut profile.string_table, &mut strings, s);
    let mut locations = HashMap::new();
    let mut names = HashMap::new();
    let mut functions = HashMap::new();
    for (stack, count) in report.data {
        let mut ids = Vec::new();
        let mut signal = false;
        for frame in &stack.frames {
            if signal {
                signal = false;
                continue;
            }
            let pc = frame.ip() as usize;
            if let Some(id) = locations.get(&pc) {
                ids.push(*id);
                continue;
            }
            let mut line = Vec::new();
            let mut internal = false;
            backtrace::resolve_frame(frame, |symbol| {
                let symbol = pprof::Symbol::from(symbol);
                let name = symbol.name();
                if name == "perf_signal_handler" || name == "_perf_signal_handler" {
                    signal = true;
                    return;
                }
                if name.starts_with("backtrace::backtrace::")
                    || name.contains("pprof::profiler::perf_signal_handler")
                    || name.contains("pprof::backtrace::")
                {
                    internal = true;
                    return;
                }
                let name_id = text(name.clone());
                let filename = text(symbol.filename().into_owned());
                let function_id = *functions.entry((name_id, filename)).or_insert_with(|| {
                    let id = profile.function.len() as u64 + 1;
                    profile.function.push(Function {
                        id,
                        name: name_id,
                        system_name: text(symbol.sys_name().into_owned()),
                        filename,
                        ..Default::default()
                    });
                    id
                });
                names.entry(pc).or_insert(name);
                line.push(Line {
                    function_id,
                    line: i64::from(symbol.lineno()),
                });
            });
            if !line.is_empty() && !signal && !internal {
                let id = profile.location.len() as u64 + 1;
                profile.location.push(Location {
                    id,
                    address: pc as u64,
                    line,
                    ..Default::default()
                });
                locations.insert(pc, id);
                ids.push(id);
            }
        }
        if !ids.is_empty() {
            let thread = String::from_utf8_lossy(&stack.thread_name[..stack.thread_name_length]);
            profile.sample.push(Sample {
                location_id: ids,
                value: vec![count as i64, count as i64 * profile.period],
                label: vec![Label {
                    key: text("thread".into()),
                    str: text(thread.into_owned()),
                    ..Default::default()
                }],
            });
        }
    }
    Ok((profile, names))
}

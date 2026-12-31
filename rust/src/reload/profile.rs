//! Opt-in, loopback-only diagnostics. Hold the capture permit until
//! collection stops, even if the client disconnects.
mod go_trace;
#[cfg(all(
    target_os = "linux",
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod native;
use crate::metrics::Workers;
use axum::{
    Router,
    extract::Request,
    http::{Method, StatusCode, Uri, header, uri::Authority},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::get,
};

use std::{io::Write, net::IpAddr, sync::mpsc, time::Duration};
use tokio::sync::Semaphore;
static AVAILABLE: Semaphore = Semaphore::const_new(1);

pub(super) fn router(workers: Workers, profile: super::Profile) -> Router {
    let router = Router::new();
    #[cfg(all(
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    let router = native::routes(router, &workers, matches!(profile, super::Profile::Heap));
    router
        .route("/debug/pprof", get(move || index(profile)))
        .route("/debug/pprof/", get(move || index(profile)))
        .route(
            "/debug/pprof/trace",
            get(trace).layer(axum::Extension(workers)),
        )
        .route("/debug/pprof/cmdline", get(cmdline))
        .route_layer(middleware::from_fn(protect))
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

async fn index(mode: super::Profile) -> Html<String> {
    let profile = if matches!(mode, super::Profile::Trace) {
        ""
    } else if matches!(mode, super::Profile::Heap) {
        r#"<a href="/debug/pprof/heap">Live heap profile</a> · <a href="/debug/pprof/allocs">Cumulative allocations</a> (requires prof_accum:true)"#
    } else {
        r#"<a href="/debug/pprof/profile?seconds=30">CPU profile</a> (gzip pprof, 30 seconds) · <a href="/debug/pprof/symbol">Sampled symbols</a>"#
    };
    let threads = if super::Profile::SAMPLING {
        r#"<p><a href="/debug/pprof/threadcreate">Thread creation profile</a> · <a href="/debug/pprof/threadcreate?debug=1">Creation stacks</a></p>"#
    } else {
        ""
    };
    let locks = if super::Profile::LOCKS {
        r#"<p><a href="/debug/pprof/block">Contended lock waits</a> · <a href="/debug/pprof/mutex">Previous lock holders</a></p>"#
    } else {
        ""
    };
    let tasks = if super::Profile::TASKS {
        r#"<p><a href="/debug/pprof/goroutine">Tokio task profile</a> · <a href="/debug/pprof/goroutine?debug=2">Task stacks</a></p>"#
    } else {
        ""
    };
    Html(format!(
        r#"<!doctype html><title>mosdns-rust profiles</title>
<h1>mosdns-rust profiles</h1>
<p>{profile}</p>{threads}{locks}{tasks}
<p>Tokio worker counters (1 second): <a href="/debug/pprof/trace?seconds=1">Go trace</a> · <a href="/debug/pprof/trace?format=chrome&amp;seconds=1">Chrome trace JSON</a></p>
<p><a href="/debug/pprof/cmdline">Command line</a></p>"#
    ))
}

fn text_response(bytes: Vec<u8>) -> Response {
    ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], bytes).into_response()
}

fn attachment(content_type: &'static str, filename: &str, bytes: Vec<u8>) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type.to_owned()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{filename}\""),
            ),
        ],
        bytes,
    )
        .into_response()
}

fn query_param<'a>(uri: &'a Uri, prefix: &str) -> Option<&'a str> {
    uri.query()
        .unwrap_or_default()
        .split('&')
        .find_map(|pair| pair.strip_prefix(prefix))
}

async fn cmdline() -> Response {
    use std::os::unix::ffi::OsStringExt;
    let parts: Vec<_> = std::env::args_os().map(OsStringExt::into_vec).collect();
    text_response(parts.join(&0))
}

fn seconds(uri: &Uri) -> Option<&str> {
    query_param(uri, "seconds=")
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
    let (go, content_type, filename) = match query_param(&uri, "format=") {
        None | Some("go") => (true, "application/octet-stream", "trace"),
        Some("chrome") => (false, "application/json", "trace.json"),
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    let bytes = capture(move |cancel| worker_trace(duration, cancel, workers, go)).await?;
    Ok(attachment(content_type, filename, bytes))
}

fn worker_trace(
    duration: Duration,
    cancel: mpsc::Receiver<()>,
    workers: Workers,
    go: bool,
) -> anyhow::Result<Vec<u8>> {
    use std::time::Instant;
    let mut bytes = br#"{"traceEvents":["#.to_vec();
    let start = Instant::now();
    let mut trace = go.then(|| go_trace::Trace::new(start, workers.len()));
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
            let values = [
                ("alive_tasks", m.num_alive_tasks() as u128),
                ("global_queue_depth", m.global_queue_depth() as u128),
                ("busy_us", m.worker_total_busy_duration(0).as_micros()),
                ("parks", m.worker_park_count(0) as u128),
            ];
            if let Some(t) = &mut trace {
                t.sample(tid, &values);
                continue;
            }
            for (name, value) in values {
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
        if let Some(t) = &mut trace {
            t.pause();
        }
        if !matches!(
            cancel.recv_timeout(wait),
            Err(mpsc::RecvTimeoutError::Timeout)
        ) {
            return Ok(Vec::new());
        }
        if let Some(t) = &mut trace {
            t.resume();
        }
    }
    if let Some(t) = trace {
        return Ok(t.finish());
    }
    bytes.extend_from_slice(b"]}");
    Ok(bytes)
}

//! Native sampling support for GNU/Linux on x86-64 and AArch64.
//! SIGPROF and ITIMER_PROF are process resources.
use super::*;
use axum::extract::State;
use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
};
#[cfg(feature = "heap-profile")]
mod allocs;
#[cfg(feature = "lock-profile")]
mod locks;
#[cfg(tokio_unstable)]
mod tasks;
mod threads;

use flate2::{Compression, write::GzEncoder};
use pprof::protos::{Function, Label, Line, Location, Message, Profile, Sample};
type Symbols = Arc<RwLock<HashMap<usize, String>>>;

pub(super) fn routes(router: Router, _workers: &Workers, heap: bool) -> Router {
    let sampling = Router::new().route("/debug/pprof/threadcreate", get(threads::snapshot));
    #[cfg(feature = "lock-profile")]
    let sampling = sampling
        .route("/debug/pprof/block", get(locks::report))
        .route("/debug/pprof/mutex", get(locks::report));
    #[cfg(tokio_unstable)]
    let sampling = sampling.route(
        "/debug/pprof/goroutine",
        get(tasks::snapshot).layer(axum::Extension(_workers.clone())),
    );
    // Never interrupt jemalloc's stack sampling with a second profiler.
    let sampling = if heap {
        #[cfg(feature = "heap-profile")]
        let sampling = sampling
            .route("/debug/pprof/heap", get(|| heap_snapshot(false)))
            .route("/debug/pprof/allocs", get(|| heap_snapshot(true)));
        sampling
    } else {
        sampling
            .route("/debug/pprof/profile", get(cpu))
            .route("/debug/pprof/symbol", get(symbol))
    };
    router.merge(sampling.with_state(Symbols::default()))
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
    Ok(attachment(
        "application/octet-stream",
        if cumulative {
            "allocs.pb.gz"
        } else {
            "heap.pb.gz"
        },
        bytes,
    ))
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
    Ok(attachment("application/octet-stream", "profile", bytes))
}

fn wait_sample(cancel: &mpsc::Receiver<()>, duration: Duration) -> bool {
    matches!(
        cancel.recv_timeout(duration),
        Err(mpsc::RecvTimeoutError::Timeout)
    )
}

fn unix_nanos() -> anyhow::Result<i64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos()
        .try_into()?)
}

fn report_response(text: bool, filename: &str, bytes: Vec<u8>) -> Response {
    if text {
        text_response(bytes)
    } else {
        attachment("application/octet-stream", filename, bytes)
    }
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
    if !wait_sample(&cancel, duration) {
        return Ok(Vec::new());
    }
    // Stop SIGPROF before symbol resolution, which takes allocator and
    // loader locks. Preserve real instruction addresses in stripped builds.
    let report = guard.report().build_unresolved()?;
    drop(guard);
    let (profile, names) = symbolize(report)?;
    *symbols.write().unwrap_or_else(|e| e.into_inner()) = names;
    compressed(&profile)
}

fn compressed(profile: &Profile) -> anyhow::Result<Vec<u8>> {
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
    let period = profile.period;
    let stacks = report.data.iter().map(|(stack, count)| Stack {
        frames: &stack.frames,
        thread: String::from_utf8_lossy(&stack.thread_name[..stack.thread_name_length])
            .into_owned(),
        values: vec![*count as i64, *count as i64 * period],
    });
    let names = fill_stacks(&mut profile, stacks, false);
    Ok((profile, names))
}

struct Stack<'a> {
    frames: &'a [backtrace::Frame],
    thread: String,
    values: Vec<i64>,
}

fn fill_stacks<'a>(
    profile: &mut Profile,
    stacks: impl Iterator<Item = Stack<'a>>,
    creation: bool,
) -> HashMap<usize, String> {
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
    for stack in stacks {
        let mut ids = Vec::new();
        let mut signal = false;
        for frame in stack.frames {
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
                    || (creation && name.contains("mosdns_rust::thread_profile::prepare"))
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
            if (creation || !line.is_empty()) && !signal && !internal {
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
        if creation || !ids.is_empty() {
            profile.sample.push(Sample {
                location_id: ids,
                value: stack.values,
                label: vec![Label {
                    key: text("thread".into()),
                    str: text(stack.thread),
                    ..Default::default()
                }],
            });
        }
    }
    names
}

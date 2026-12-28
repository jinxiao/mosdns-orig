//! Tokio's current-thread schedulers can only dump themselves. Keep symbol
//! resolution off the DNS workers and the profiling slot until all work ends.
use super::*;
use pprof::protos::ValueType;
use tokio::{runtime::Dump, task::JoinSet, time::Instant};

const MAX_TASKS: usize = 1024;
const MAX_BYTES: usize = 8 << 20;

// timeout_at can poll the inner future before the timer. A synchronous
// dump on the API worker itself may prevent the timer from being polled.
fn check_deadline(deadline: Instant) -> Result<(), StatusCode> {
    if Instant::now() >= deadline {
        return Err(StatusCode::GATEWAY_TIMEOUT);
    }
    Ok(())
}

pub(super) async fn snapshot(
    axum::Extension(workers): axum::Extension<Workers>,
    uri: Uri,
) -> Result<Response, StatusCode> {
    let text = match uri
        .query()
        .unwrap_or_default()
        .split('&')
        .find_map(|p| p.strip_prefix("debug="))
    {
        None | Some("0") => false,
        Some("1" | "2") => true,
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    let permit = Arc::new(AVAILABLE.try_acquire().map_err(|_| StatusCode::CONFLICT)?);
    let mut remaining = MAX_TASKS;
    let mut handles = Vec::with_capacity(workers.len());
    for slot in workers.iter() {
        let handle = slot.get().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        remaining = remaining
            .checked_sub(handle.metrics().num_alive_tasks())
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        handles.push(handle);
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut jobs = JoinSet::new();
    for (index, handle) in handles.into_iter().enumerate() {
        let permit = permit.clone();
        jobs.spawn_on(
            async move {
                let _permit = permit;
                check_deadline(deadline)?;
                Ok::<_, StatusCode>((index, tokio::runtime::Handle::current().dump().await))
            },
            handle,
        );
    }
    let dumps = tokio::time::timeout_at(deadline, async {
        let mut dumps = Vec::new();
        let mut remaining = MAX_TASKS;
        while let Some(result) = jobs.join_next().await {
            let (index, dump) = result.map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
            remaining = remaining
                .checked_sub(dump.tasks().iter().count())
                .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
            dumps.push((index, dump));
        }
        Ok::<_, StatusCode>(dumps)
    })
    .await
    .map_err(|_| StatusCode::GATEWAY_TIMEOUT)??;
    check_deadline(deadline)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        if text {
            let mut bytes = Vec::new();
            for (worker, dump) in dumps {
                for task in dump.tasks().iter() {
                    writeln!(
                        bytes,
                        "worker {worker} task {}\n{}",
                        task.id(),
                        task.trace()
                    )
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                    if bytes.len() > MAX_BYTES {
                        return Err(StatusCode::SERVICE_UNAVAILABLE);
                    }
                }
            }
            return Ok(
                ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], bytes).into_response(),
            );
        }
        let bytes = encode(dumps)?;
        Ok((
            [
                (header::CONTENT_TYPE, "application/octet-stream"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"goroutine\"",
                ),
            ],
            bytes,
        )
            .into_response())
    })
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
}

// A select! can wait on several leaves. Count a task once, using its
// first captured stack. The text representation includes every branch.
fn encode(dumps: Vec<(usize, Dump)>) -> Result<Vec<u8>, StatusCode> {
    let mut profile = Profile {
        string_table: ["", "tokio_tasks", "count", "worker"]
            .map(String::from)
            .into(),
        sample_type: vec![ValueType { ty: 1, unit: 2 }],
        ..Profile::default()
    };
    let mut strings = HashMap::new();
    let mut locations = HashMap::new();
    let mut functions = HashMap::new();
    for (worker, dump) in dumps {
        let label = Label {
            key: 3,
            str: intern(&mut profile.string_table, &mut strings, worker.to_string()),
            ..Label::default()
        };
        for task in dump.tasks().iter() {
            let mut ids = vec![];
            let mut text = |s| intern(&mut profile.string_table, &mut strings, s);
            if let Some(trace) = task.trace().resolve_backtraces().first() {
                for frame in trace.frames() {
                    let address = frame.ip() as u64;
                    let id = *locations.entry(address).or_insert_with(|| {
                        let id = profile.location.len() as u64 + 1;
                        let mut line = vec![];
                        for symbol in frame.symbols() {
                            let Some(name) = symbol.name_demangled() else {
                                continue;
                            };
                            let name = text(name.to_owned());
                            let filename = symbol
                                .filename()
                                .map_or(0, |f| text(f.display().to_string()));
                            let function_id =
                                *functions.entry((name, filename)).or_insert_with(|| {
                                    let id = profile.function.len() as u64 + 1;
                                    profile.function.push(Function {
                                        id,
                                        name,
                                        system_name: name,
                                        filename,
                                        ..Default::default()
                                    });
                                    id
                                });
                            line.push(Line {
                                function_id,
                                line: i64::from(symbol.lineno().unwrap_or(0)),
                            });
                        }
                        profile.location.push(Location {
                            id,
                            address,
                            line,
                            ..Default::default()
                        });
                        id
                    });
                    ids.push(id);
                }
            }
            profile.sample.push(Sample {
                location_id: ids,
                value: vec![1],
                label: vec![label.clone()],
            });
        }
    }
    if profile.encoded_len() > MAX_BYTES {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder
        .write_all(&profile.encode_to_vec())
        .and_then(|()| encoder.finish())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

#[tokio::test(start_paused = true)]
async fn ready_result_does_not_extend_the_deadline() {
    let deadline = Instant::now() + Duration::from_secs(3);
    assert!(check_deadline(deadline).is_ok());
    tokio::time::advance(Duration::from_secs(3)).await;
    assert_eq!(check_deadline(deadline), Err(StatusCode::GATEWAY_TIMEOUT));
}

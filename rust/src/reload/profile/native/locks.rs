//! pprof reports of completed waits on instrumented synchronous locks.
use super::*;
use crate::contention::{Counts, snapshot};
use pprof::protos::ValueType;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub(super) async fn report(uri: Uri) -> Result<Response, StatusCode> {
    let holder = uri.path().ends_with("/mutex");
    let (text, duration) = threads::options(&uri)?;
    let bytes = capture(move |cancel| {
        let mut counts = snapshot(holder);
        let mut duration_nanos = 0;
        if let Some(duration) = duration {
            let start = Instant::now();
            if !matches!(
                cancel.recv_timeout(duration),
                Err(mpsc::RecvTimeoutError::Timeout)
            ) {
                return Ok(Vec::new());
            }
            let mut end = snapshot(holder);
            duration_nanos = start.elapsed().as_nanos().try_into()?;
            for (site, [n, ns]) in counts {
                if let Some(steps) = end.get_mut(site) {
                    steps[0] -= n;
                    steps[1] -= ns;
                }
            }
            end.retain(|_, values| values[0] != 0);
            counts = end;
        }
        if text {
            render(&counts, holder)
        } else {
            compressed(&encode(&counts, duration_nanos)?)
        }
    })
    .await?;
    if text {
        return Ok(([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], bytes).into_response());
    }
    let filename = match (holder, duration.is_some()) {
        (false, false) => "block",
        (true, false) => "mutex",
        (false, true) => "block-delta",
        (true, true) => "mutex-delta",
    };
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_owned()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{filename}\""),
            ),
        ],
        bytes,
    )
        .into_response())
}

fn render(counts: &Counts, holder: bool) -> anyhow::Result<Vec<u8>> {
    let mut out = Vec::new();
    let title = if holder { "mutex" } else { "contention" };
    // One tick per nanosecond. Never present raw CPU cycles.
    writeln!(out, "--- {title}:\ncycles/second=1000000000")?;
    if holder {
        writeln!(out, "sampling period=1")?;
    }
    for (site, [n, ns]) in counts {
        writeln!(out, "{ns} {n} @ {site}")?;
    }
    Ok(out)
}

fn encode(counts: &Counts, duration_nanos: i64) -> anyhow::Result<Profile> {
    let mut profile = Profile {
        string_table: ["", "contentions", "count", "delay", "nanoseconds"]
            .map(String::from)
            .into(),
        sample_type: vec![ValueType { ty: 1, unit: 2 }, ValueType { ty: 3, unit: 4 }],
        period_type: Some(ValueType { ty: 1, unit: 2 }),
        period: 1,
        time_nanos: SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_nanos()
            .try_into()?,
        duration_nanos,
        ..Profile::default()
    };
    // Locations are source positions, not instruction addresses.
    for (site, values) in counts {
        let id = profile.function.len() as u64 + 1;
        let name = profile.string_table.len() as i64;
        profile.string_table.push(site.to_string());
        profile.string_table.push(site.file().to_owned());
        profile.function.push(Function {
            id,
            name,
            system_name: name,
            filename: name + 1,
            ..Function::default()
        });
        profile.location.push(Location {
            id,
            line: vec![Line {
                function_id: id,
                line: i64::from(site.line()),
            }],
            ..Location::default()
        });
        profile.sample.push(Sample {
            location_id: vec![id],
            value: values.to_vec(),
            ..Sample::default()
        });
    }
    Ok(profile)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delay_is_the_default_sample_and_uses_nanoseconds() {
        let site = std::panic::Location::caller();
        let counts = Counts::from([(site, [3, 2_500_000])]);
        let p = encode(&counts, 1_000_000_000).unwrap();
        assert_eq!(p.sample[0].value, [3, 2_500_000]);
        assert_eq!(
            p.string_table[p.sample_type[1].unit as usize],
            "nanoseconds"
        );
        assert_eq!(p.duration_nanos, 1_000_000_000);
        assert_eq!(p.location[0].line[0].line, i64::from(site.line()));
        assert_eq!(p.string_table[p.function[0].filename as usize], site.file());
        let text = String::from_utf8(render(&counts, true).unwrap()).unwrap();
        assert!(text.contains(&format!("2500000 3 @ {site}")));
    }
}

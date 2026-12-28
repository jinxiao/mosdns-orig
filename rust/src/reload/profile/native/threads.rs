//! Cumulative confirmed thread starts, grouped by role and parent stack.
use super::*;
use pprof::protos::ValueType;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub(super) fn options(uri: &Uri) -> Result<(bool, Option<Duration>), StatusCode> {
    let debug = uri
        .query()
        .unwrap_or_default()
        .split('&')
        .find_map(|p| p.strip_prefix("debug="));
    let text = match debug {
        None | Some("0") => false,
        Some("1" | "2") => true,
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    let duration = match seconds(uri) {
        None => None,
        Some(s) if !text => match s.parse::<u64>() {
            Ok(n @ 1..=60) => Some(Duration::from_secs(n)),
            _ => return Err(StatusCode::BAD_REQUEST),
        },
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    Ok((text, duration))
}

pub(super) async fn snapshot(uri: Uri) -> Result<Response, StatusCode> {
    let (text, duration) = options(&uri)?;
    let bytes = capture(move |cancel| {
        let mut sites = crate::thread_profile::snapshot();
        let start = Instant::now();
        let mut duration_nanos = 0;
        if let Some(duration) = duration {
            if !matches!(
                cancel.recv_timeout(duration),
                Err(mpsc::RecvTimeoutError::Timeout)
            ) {
                return Ok(Vec::new());
            }
            // Sites are append-only and a slot changes only its count.
            let before: HashMap<_, _> = sites.iter().map(|s| (s.id, s.count)).collect();
            sites = crate::thread_profile::snapshot();
            duration_nanos = start.elapsed().as_nanos().try_into()?;
            for site in &mut sites {
                site.count -= before.get(&site.id).copied().unwrap_or(0);
            }
            sites.retain(|site| site.count > 0);
        }
        let mut profile = Profile {
            string_table: ["", "threadcreate", "count"].map(String::from).into(),
            sample_type: vec![ValueType { ty: 1, unit: 2 }],
            period_type: Some(ValueType { ty: 1, unit: 2 }),
            period: 1,
            time_nanos: SystemTime::now()
                .duration_since(UNIX_EPOCH)?
                .as_nanos()
                .try_into()?,
            duration_nanos,
            ..Profile::default()
        };
        let stacks = sites.iter().map(|site| Stack {
            frames: &site.frames,
            thread: site.role.to_owned(),
            values: vec![site.count],
        });
        fill_stacks(&mut profile, stacks, true);
        if text {
            render(&profile)
        } else {
            compressed(&profile)
        }
    })
    .await?;
    if text {
        return Ok(([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], bytes).into_response());
    }
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (
                header::CONTENT_DISPOSITION,
                if duration.is_some() {
                    "attachment; filename=\"threadcreate-delta\""
                } else {
                    "attachment; filename=\"threadcreate\""
                },
            ),
        ],
        bytes,
    )
        .into_response())
}

// Locations and functions are assigned dense one-based IDs by fill_stacks.
fn render(profile: &Profile) -> anyhow::Result<Vec<u8>> {
    let mut out = Vec::new();
    let total: i64 = profile.sample.iter().map(|s| s.value[0]).sum();
    writeln!(out, "threadcreate profile: total {total}")?;
    for sample in &profile.sample {
        write!(out, "{} @", sample.value[0])?;
        let locations = sample
            .location_id
            .iter()
            .map(|&id| &profile.location[id as usize - 1]);
        for loc in locations.clone() {
            write!(out, " {:#x}", loc.address)?;
        }
        writeln!(
            out,
            "\n# thread: {}",
            profile.string_table[sample.label[0].str as usize]
        )?;
        for loc in locations {
            for line in &loc.line {
                let func = &profile.function[line.function_id as usize - 1];
                writeln!(
                    out,
                    "#\t{:#x}\t{}\t{}:{}",
                    loc.address,
                    profile.string_table[func.name as usize],
                    profile.string_table[func.filename as usize],
                    line.line
                )?;
            }
        }
        writeln!(out)?;
    }
    Ok(out)
}

//! jemalloc's heap_v2 aggregate rows have two count/size pairs.
//! The bracketed pair includes freed allocations when prof_accum is on.
use anyhow::{Context, Result, ensure};
use std::io::{BufRead, BufReader, Write};

pub(super) fn dump(file: std::fs::File, cumulative: bool) -> Result<Vec<u8>> {
    // The cumulative dump grows with the number of distinct allocation
    // stacks. Bound the extra text buffer retained during conversion.
    ensure!(
        file.metadata()?.len() <= 64 * 1024 * 1024,
        "jemalloc dump exceeds 64 MiB"
    );
    let profile = samples(BufReader::new(file), cumulative)?;
    if profile.is_empty() {
        return Ok(Vec::new());
    }
    // Use the jemalloc sampler correction and symbolization for both profiles.
    let profile = pprof_util::parse_jeheap(&profile[..], mappings::MAPPINGS.as_deref())?;
    let kind = if cumulative {
        "alloc_space"
    } else {
        "inuse_space"
    };
    Ok(profile.to_pprof((kind, "bytes"), ("space", "bytes"), None))
}

fn samples(mut file: impl BufRead, cumulative: bool) -> Result<Vec<u8>> {
    let mut header = String::new();
    file.read_line(&mut header)?;
    ensure!(header.starts_with("heap_v2/"), "unexpected jemalloc dump");
    let mut output = Vec::new();
    let mut line = String::new();
    let mut stack = String::new();
    loop {
        line.clear();
        if file.read_line(&mut line)? == 0 {
            break;
        }
        let row = line.trim();
        if row.starts_with("MAPPED_LIBRARIES:") {
            break;
        }
        if row.starts_with("@ ") {
            ensure!(stack.is_empty(), "missing aggregate for stack");
            std::mem::swap(&mut line, &mut stack);
        } else if row.starts_with("t*:") && !stack.is_empty() {
            let (live, total) = row[3..]
                .split_once('[')
                .context("missing cumulative samples")?;
            let pair = if cumulative {
                total
                    .strip_suffix(']')
                    .context("invalid cumulative samples")?
            } else {
                live
            };
            let (count, bytes) = pair.split_once(':').context("invalid allocation sample")?;
            let count: u64 = count.trim().parse()?;
            let bytes: u64 = bytes.trim().parse()?;
            if count != 0 && bytes != 0 {
                if output.is_empty() {
                    output.extend_from_slice(header.as_bytes());
                }
                output.extend_from_slice(stack.as_bytes());
                writeln!(output, "t*: {count}: {bytes}")?;
            }
            stack.clear();
        }
    }
    ensure!(stack.is_empty(), "truncated jemalloc dump");
    // An empty live profile is valid. Zero cumulative counts indicate that
    // no history is available (prof_accum defaults to off).
    if !cumulative && output.is_empty() {
        return Ok(header.into_bytes());
    }
    Ok(output)
}

#[test]
fn cumulative_counts_include_freed_stacks_and_ignore_per_thread_rows() {
    let raw = b"heap_v2/4096\n  t*: 1: 9 [10: 60]\n@ 0x1001\n  t*: 0: 0 [9: 51]\n  t0: 0: 0 [9: 51]\n@ 0x2001\n  t*: 1: 9 [1: 9]\n";
    assert_eq!(
        samples(&raw[..], true).unwrap(),
        b"heap_v2/4096\n@ 0x1001\nt*: 9: 51\n@ 0x2001\nt*: 1: 9\n"
    );
    assert_eq!(
        samples(&raw[..], false).unwrap(),
        b"heap_v2/4096\n@ 0x2001\nt*: 1: 9\n"
    );
    assert!(
        samples(&b"heap_v2/1\n@ 0x1\nt*: 1: 20 [0: 0]\n"[..], true)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        samples(&b"heap_v2/1\n@ 0x1\nt*: 0: 0 [1: 7]\n"[..], false).unwrap(),
        b"heap_v2/1\n"
    );
    assert!(samples(&b"heap_v2/1\n@ 0x1\n"[..], false).is_err());
}

#[test]
fn reject_large_dumps_before_decoding_either_profile() {
    for cumulative in [true, false] {
        let file = tempfile::tempfile().unwrap();
        file.set_len(64 * 1024 * 1024 + 1).unwrap();
        assert!(
            dump(file, cumulative)
                .unwrap_err()
                .to_string()
                .contains("64 MiB")
        );
    }
}

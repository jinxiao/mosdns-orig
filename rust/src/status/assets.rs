//! GET semantics of Go's ServeFileFS for the embedded, nonempty status assets.
//! These files have neither a modification timestamp nor an entity tag.
use axum::{
    body::Bytes,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use std::{io::Write, ops::Range};

// Only a wildcard can match. Skip quoted tags (possibly containing commas
// or stars), stopping at a malformed tag as net/http does.
fn wildcard(mut tags: &[u8]) -> bool {
    loop {
        tags = tags.trim_ascii_start();
        if tags.starts_with(b"*") {
            return true;
        }
        if let Some(rest) = tags.strip_prefix(b",") {
            tags = rest;
            continue;
        }
        let Some(tag) = tags.strip_prefix(b"W/").unwrap_or(tags).strip_prefix(b"\"") else {
            return false;
        };
        let Some(end) = tag.iter().position(|&b| b == b'"') else {
            return false;
        };
        if tag[..end].iter().any(|&b| b <= b' ' || b == 127) {
            return false;
        }
        tags = &tag[end + 1..];
    }
}

enum Invalid {
    Syntax,
    Outside,
}

fn ranges(header: &[u8], size: usize) -> Result<Vec<Range<usize>>, Invalid> {
    let list = header.strip_prefix(b"bytes=").ok_or(Invalid::Syntax)?;
    // Go 1.27 ignores headers with more than 200 ranges, including empty fields.
    if list.split(|&b| b == b',').take(201).count() > 200 {
        return Ok(vec![]);
    }
    let number = |s: &[u8]| {
        std::str::from_utf8(s)
            .map_err(|_| Invalid::Syntax)?
            .parse::<i64>()
            .ok()
            .filter(|&i| i >= 0)
            .map(|n| n.min(size as i64) as usize)
            .ok_or(Invalid::Syntax)
    };
    let mut parts = Vec::new();
    let mut outside = false;
    let mut total = 0;
    for item in list
        .split(|&b| b == b',')
        .map(<[u8]>::trim_ascii)
        .filter(|s| !s.is_empty())
    {
        let dash = item
            .iter()
            .position(|&b| b == b'-')
            .ok_or(Invalid::Syntax)?;
        let (a, b) = (item[..dash].trim_ascii(), item[dash + 1..].trim_ascii());
        let part = if a.is_empty() {
            if b.starts_with(b"-") {
                return Err(Invalid::Syntax);
            }
            size - number(b)?..size
        } else {
            let start = number(a)?;
            if start >= size {
                outside = true;
                continue;
            }
            let end = if b.is_empty() {
                size
            } else {
                (number(b)? + 1).min(size)
            };
            if end <= start {
                return Err(Invalid::Syntax);
            }
            start..end
        };
        total += part.len();
        parts.push(part);
    }
    if outside && parts.is_empty() {
        return Err(Invalid::Outside);
    }
    if total > size {
        parts.clear();
    }
    Ok(parts)
}

fn description(part: &Range<usize>, size: usize) -> String {
    format!("bytes {}-{}/{size}", part.start, part.end - 1)
}

pub(super) fn serve(headers: &HeaderMap, mime: &'static str, asset: &'static [u8]) -> Response {
    let value = |key| headers.get(key).map_or(&[][..], |v| v.as_bytes());
    let required = value(header::IF_MATCH);
    if !required.is_empty() && !wildcard(required) {
        return StatusCode::PRECONDITION_FAILED.into_response();
    }
    if wildcard(value(header::IF_NONE_MATCH)) {
        return StatusCode::NOT_MODIFIED.into_response();
    }
    let range = value(header::RANGE);
    let parts = if range.is_empty() || !value(header::IF_RANGE).is_empty() {
        Vec::new()
    } else {
        match ranges(range, asset.len()) {
            Ok(parts) => parts,
            Err(Invalid::Syntax) => {
                return (StatusCode::RANGE_NOT_SATISFIABLE, "invalid range\n").into_response();
            }
            Err(Invalid::Outside) => {
                return (
                    StatusCode::RANGE_NOT_SATISFIABLE,
                    [(header::CONTENT_RANGE, format!("bytes */{}", asset.len()))],
                    "invalid range: failed to overlap\n",
                )
                    .into_response();
            }
        }
    };
    let accepted = [(header::ACCEPT_RANGES, "bytes")];
    let data = Bytes::from_static(asset);
    match parts.as_slice() {
        [] => (accepted, [(header::CONTENT_TYPE, mime)], data).into_response(),
        [part] => (
            StatusCode::PARTIAL_CONTENT,
            accepted,
            [(header::CONTENT_TYPE, mime)],
            [(header::CONTENT_RANGE, description(part, asset.len()))],
            data.slice(part.clone()),
        )
            .into_response(),
        _ => {
            let boundary = format!(
                "{:032x}{:028x}",
                rand::random::<u128>(),
                rand::random::<u128>() >> 16
            );
            let mut body = Vec::new();
            for part in parts {
                write!(
                    &mut body,
                    "--{boundary}\r\nContent-Range: {}\r\nContent-Type: {mime}\r\n\r\n",
                    description(&part, asset.len())
                )
                .unwrap();
                body.extend_from_slice(&data[part]);
                body.extend_from_slice(b"\r\n");
            }
            write!(&mut body, "--{boundary}--\r\n").unwrap();
            (
                StatusCode::PARTIAL_CONTENT,
                accepted,
                [(
                    header::CONTENT_TYPE,
                    format!("multipart/byteranges; boundary={boundary}"),
                )],
                body,
            )
                .into_response()
        }
    }
}

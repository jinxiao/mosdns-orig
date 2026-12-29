//! The trace endpoint uses only the media type returned by Go's
//! mime.ParseMediaType. Malformed optional parameters stop parsing but
//! preserve the type. Conflicting duplicates invalidate the type itself.
use axum::http::HeaderValue;
use std::collections::HashMap;

pub(super) fn is_json(header: &HeaderValue) -> bool {
    let input = header.as_bytes();
    let (media, mut rest) =
        input.split_at(input.iter().position(|&b| b == b';').unwrap_or(input.len()));
    if !std::str::from_utf8(media).is_ok_and(|s| s.trim().eq_ignore_ascii_case("application/json"))
    {
        return false;
    }
    let mut seen = HashMap::new();
    while let Some((key, value, next)) = parameter(rest) {
        match seen.entry(key.to_ascii_lowercase()) {
            std::collections::hash_map::Entry::Occupied(e) if *e.get() != value => return false,
            entry => {
                entry.or_insert(value);
            }
        }
        rest = next;
    }
    true
}

const SPECIAL: &[u8] = br#"()<>@,;:\"/[]?="#;

fn token(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let n = input
        .iter()
        .take_while(|b| b.is_ascii_graphic() && !SPECIAL.contains(b))
        .count();
    (n != 0).then(|| input.split_at(n))
}

// Quoted values can contain arbitrary non-UTF8 bytes. Decode only the
// leading rune for Unicode whitespace, without rescanning the full header.
fn skip_space(mut input: &[u8]) -> &[u8] {
    loop {
        input = input.trim_ascii_start();
        if input.first().is_none_or(u8::is_ascii) {
            return input;
        }
        let prefix = &input[..input.len().min(4)];
        let c = prefix
            .utf8_chunks()
            .next()
            .and_then(|chunk| chunk.valid().chars().next());
        match c {
            Some(c) if c.is_whitespace() => input = &input[c.len_utf8()..],
            _ => return input,
        }
    }
}

fn parameter(input: &[u8]) -> Option<(&[u8], Vec<u8>, &[u8])> {
    let (key, rest) = token(skip_space(skip_space(input).strip_prefix(b";")?))?;
    let value = skip_space(skip_space(rest).strip_prefix(b"=")?);
    let Some(mut quoted) = value.strip_prefix(b"\"") else {
        let (value, rest) = token(value)?;
        return Some((key, value.to_vec(), rest));
    };
    let mut decoded = Vec::new();
    while let Some((&byte, rest)) = quoted.split_first() {
        quoted = rest;
        match byte {
            b'"' => return Some((key, decoded, rest)),
            b'\\' if rest.first().is_some_and(|b| SPECIAL.contains(b)) => {
                decoded.push(rest[0]);
                quoted = &rest[1..];
            }
            _ => decoded.push(byte),
        }
    }
    None
}

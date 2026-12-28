//! Query parsing and netip-compatible errors for the reverse lookup API.
//! Only std::net decides which address bytes to use for a lookup.
use axum::http::Uri;
use percent_encoding::percent_decode_str;
use std::{borrow::Cow, fmt::Write, net::IpAddr, sync::LazyLock};

pub(super) fn address(uri: &Uri) -> Result<IpAddr, String> {
    const MISSING: &str = "no 'ip' query parameter found\n";
    let query = uri.query().unwrap_or_default();
    if query.len() >= 10_000 && query.matches('&').count() >= 10_000 {
        return Err(MISSING.into());
    }
    let (_, value) = query
        .split('&')
        .filter(|arg| !arg.contains(';') && crate::http::valid_encoding(arg))
        .map(|arg| arg.split_once('=').unwrap_or((arg, "")))
        .find(|(key, _)| percent_decode_str(key).eq(b"ip".iter().copied()))
        .filter(|(_, value)| !value.is_empty())
        .ok_or(MISSING)?;
    let decoded;
    let value = if value.contains('+') {
        decoded = value.replace('+', " ");
        &decoded
    } else {
        value
    };
    let bytes: Cow<'_, [u8]> = percent_decode_str(value).into();
    // Go discards the zone when converting IPv6 to its 16-byte lookup key.
    // A zone can contain arbitrary bytes, even if it isn't valid UTF-8.
    let mut parts = bytes.splitn(2, |&c| c == b'%');
    let ip = std::str::from_utf8(parts.next().unwrap()).ok();
    let parsed = match parts.next() {
        None => ip.and_then(|s| s.parse().ok()),
        Some([]) => None,
        Some(_) => ip.and_then(|s| s.parse().ok()).map(IpAddr::V6),
    };
    parsed.ok_or_else(|| error(&bytes))
}

fn quote(bytes: &[u8]) -> String {
    static PRINT: LazyLock<crate::regexp::Patterns> =
        LazyLock::new(|| crate::regexp::compile([r"^[\p{L}\p{M}\p{N}\p{P}\p{S}]$"]).unwrap());
    let mut s = String::from("\"");
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '"' | '\\' => {
                    s.push('\\');
                    s.push(c);
                }
                '\x07' => s.push_str("\\a"),
                '\x08' => s.push_str("\\b"),
                '\t' => s.push_str("\\t"),
                '\n' => s.push_str("\\n"),
                '\x0b' => s.push_str("\\v"),
                '\x0c' => s.push_str("\\f"),
                '\r' => s.push_str("\\r"),
                ' '..='~' => s.push(c),
                _ if c.is_ascii() => write!(s, "\\x{:02x}", c as u32).unwrap(),
                _ if PRINT.is_match(c.encode_utf8(&mut [0; 4])) => s.push(c),
                _ if c as u32 <= 0xffff => write!(s, "\\u{:04x}", c as u32).unwrap(),
                _ => write!(s, "\\U{:08x}", c as u32).unwrap(),
            }
        }
        for byte in chunk.invalid() {
            write!(s, "\\x{byte:02x}").unwrap();
        }
    }
    s.push('"');
    s
}

type Problem<'a> = (&'static str, &'a [u8]);

fn error(input: &[u8]) -> String {
    let (reason, tail) = match input.iter().find(|b| matches!(b, b'.' | b':' | b'%')) {
        Some(b'.') => ipv4(input).unwrap_or(("unable to parse IP", &[])),
        Some(b':') => ipv6(input),
        Some(b'%') => ("missing IPv6 address", &[][..]),
        _ => ("unable to parse IP", &[][..]),
    };
    let mut text = format!("ParseAddr({}): {reason}", quote(input));
    if !tail.is_empty() {
        write!(text, " (at {})", quote(tail)).unwrap();
    }
    text.push('\n');
    text
}

// Embedded IPv4 uses the same diagnostics, with offsets relative to the
// embedded part and any zone removed from the unparsed suffix.
fn ipv4(s: &[u8]) -> Option<Problem<'_>> {
    let mut dots = 0;
    let mut start = 0;
    let mut value = 0u16;
    for (i, &b) in s.iter().enumerate() {
        match b {
            b'.' if i == start || i + 1 == s.len() => {
                return Some(("IPv4 field must have at least one digit", &s[i..]));
            }
            b'.' if dots == 3 => return Some(("IPv4 address too long", &[])),
            b'.' => {
                dots += 1;
                start = i + 1;
                value = 0;
            }
            b'0'..=b'9' => {
                if i > start && value == 0 {
                    return Some(("IPv4 field has octet with leading zero", &[]));
                }
                value = value * 10 + u16::from(b - b'0');
                if value > 255 {
                    return Some(("IPv4 field has value >255", &[]));
                }
            }
            _ => return Some(("unexpected character", &s[i..])),
        }
    }
    (dots < 3).then_some(("IPv4 address too short", &[]))
}

fn ipv6(input: &[u8]) -> Problem<'_> {
    let mut parts = input.splitn(2, |&b| b == b'%');
    let mut rest = parts.next().unwrap();
    if parts.next() == Some(b"") {
        return ("zone must be a non-empty string", &[]);
    }
    let mut compressed = rest.starts_with(b"::");
    if compressed {
        rest = &rest[2..];
    }
    let mut groups = 0;
    while groups < 8 && !rest.is_empty() {
        let n = rest.iter().take_while(|b| b.is_ascii_hexdigit()).count();
        if n == 0 {
            return (
                "each colon-separated field must have at least one digit",
                rest,
            );
        }
        if n > 4 {
            return ("each group must have 4 or less digits", rest);
        }
        if rest.get(n) == Some(&b'.') {
            if !compressed && groups != 6 {
                return (
                    "embedded IPv4 address must replace the final 2 fields of the address",
                    rest,
                );
            }
            if groups > 6 {
                return (
                    "too many hex fields to fit an embedded IPv4 at the end of the address",
                    rest,
                );
            }
            if let Some(problem) = ipv4(rest) {
                return problem;
            }
            groups += 2;
            rest = &[];
            break;
        }
        groups += 1;
        rest = &rest[n..];
        match rest {
            [] => break,
            [b':'] => return ("colon must be followed by more characters", rest),
            [b':', b':', ..] if compressed => return ("multiple :: in address", &rest[1..]),
            [b':', b':', tail @ ..] => {
                compressed = true;
                rest = tail;
            }
            [b':', tail @ ..] => rest = tail,
            _ => return ("unexpected character, want colon", rest),
        }
    }
    if !rest.is_empty() {
        ("trailing garbage after address", rest)
    } else if groups == 8 && compressed {
        ("the :: must expand to at least one field of zeros", &[])
    } else {
        ("address string too short", &[])
    }
}

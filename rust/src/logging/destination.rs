//! Match mlog's distinction between native paths, file URLs and other
//! sinks. Checking a configuration never opens a file or contacts a sink.
use anyhow::{Result, ensure};
use std::{ffi::OsString, os::unix::ffi::OsStringExt, path::PathBuf};

pub(super) enum Destination {
    Stderr,
    Stdout,
    File(PathBuf),
    Unregistered,
}

impl Destination {
    pub(super) fn parse(raw: &str) -> Result<Self> {
        if raw.is_empty() {
            return Ok(Self::Stderr);
        }
        // filepath.IsAbs bypasses URL parsing entirely, including escapes.
        if raw.starts_with('/') {
            return Ok(Self::File(raw.into()));
        }
        let (url, fragment) = raw.split_once('#').unwrap_or((raw, ""));
        ensure!(
            !url.bytes().any(|b| b.is_ascii_control()) && crate::http::valid_encoding(fragment),
            "invalid log.file URL"
        );
        let (mut path, query) = url.split_once('?').unwrap_or((url, ""));
        if let Some((scheme, rest)) = path.split_once(':').filter(|(s, _)| !s.contains('/')) {
            ensure!(
                scheme
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphabetic)
                    && scheme
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')),
                "invalid log.file scheme"
            );
            if !scheme.eq_ignore_ascii_case("file") {
                // Go defers the registered-sink lookup to openOutput. This
                // executable has no custom sinks. Never use the URI as a path.
                if rest.starts_with('/') {
                    ensure!(crate::http::valid_encoding(rest), "invalid log.file escape");
                    if let Some(authority) =
                        rest.strip_prefix("//").and_then(|s| s.split('/').next())
                    {
                        validate_authority(scheme, authority)?;
                    }
                }
                return Ok(Self::Unregistered);
            }
            path = if let Some(authority) = rest.strip_prefix("//") {
                let (host, _) = authority
                    .split_once('/')
                    .ok_or_else(|| anyhow::anyhow!("missing log.file path"))?;
                ensure!(
                    host.is_empty() || host == "localhost",
                    "invalid local log.file host"
                );
                &authority[host.len()..]
            } else {
                ensure!(rest.starts_with('/'), "invalid local log.file URL");
                rest
            };
        }
        ensure!(
            !path.is_empty()
                && query.is_empty()
                && fragment.is_empty()
                && crate::http::valid_encoding(path),
            "invalid log.file URL"
        );
        let decoded = percent_encoding::percent_decode_str(path).collect::<Vec<_>>();
        Ok(match decoded.as_slice() {
            b"stdout" => Self::Stdout,
            b"stderr" => Self::Stderr,
            _ => Self::File(OsString::from_vec(decoded).into()),
        })
    }
}

// Only used for offline checks of unregistered sinks. This does not
// perform name resolution, open a connection or log the URL.
fn validate_authority(scheme: &str, authority: &str) -> Result<()> {
    let host = if let Some((user, host)) = authority.rsplit_once('@') {
        ensure!(
            user.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._:~!$&'()*+,;=%@".contains(&b)),
            "invalid log.file URL"
        );
        host
    } else {
        authority
    };
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:[]<>\"".contains(&b);
    ensure!(
        host.bytes()
            .all(|b| !b.is_ascii() || allowed(b) || b == b'%'),
        "invalid log.file host"
    );
    let port = if let Some(literal) = host.strip_prefix('[') {
        ensure!(!literal.contains('['), "invalid log.file address");
        let (ip, suffix) = literal
            .rsplit_once(']')
            .ok_or_else(|| anyhow::anyhow!("invalid log.file host"))?;
        let addr = if let Some((addr, zone)) = ip.split_once("%25") {
            // net/url accepts raw Unicode but allows escapes only for
            // printable host bytes, a space or a literal percent sign.
            ensure!(!zone.is_empty(), "invalid log.file zone");
            for (i, _) in zone.match_indices('%') {
                let b = zone
                    .get(i + 1..i + 3)
                    .and_then(|s| u8::from_str_radix(s, 16).ok())
                    .ok_or_else(|| anyhow::anyhow!("invalid log.file zone"))?;
                ensure!(
                    allowed(b) || matches!(b, b' ' | b'%'),
                    "invalid log.file zone"
                );
            }
            addr
        } else {
            ip
        };
        ensure!(
            addr.parse::<std::net::Ipv6Addr>().is_ok(),
            "invalid log.file address"
        );
        suffix
    } else {
        ensure!(!host.contains('['), "invalid log.file host");
        // net/url permits percent-encoded non-ASCII bytes and percent
        // signs in a hostname. The caller already validated the hex pairs.
        for (i, _) in host.match_indices('%') {
            let hex = host
                .as_bytes()
                .get(i + 1..i + 3)
                .ok_or_else(|| anyhow::anyhow!("invalid log.file host escape"))?;
            ensure!(
                hex == b"25" || hex[0] >= b'8',
                "invalid log.file host escape"
            );
        }
        if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
            ensure!(host.matches(':').count() <= 1, "invalid log.file host");
        }
        host.rfind(':').map_or("", |i| &host[i..])
    };
    ensure!(
        port.is_empty()
            || port
                .strip_prefix(':')
                .is_some_and(|p| p.bytes().all(|b| b.is_ascii_digit())),
        "invalid log.file port"
    );
    Ok(())
}

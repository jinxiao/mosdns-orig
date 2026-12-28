//! Presentation differences between domain's zone output and Go debug_print.
//! Only called for logging, after the DNS parser has checked the record.
use crate::wire::word;
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{
    fmt::Write,
    net::{Ipv4Addr, Ipv6Addr},
};

pub(super) fn hex(out: &mut String, bytes: &[u8], upper: bool) {
    for b in bytes {
        if upper {
            write!(out, "{b:02X}").unwrap();
        } else {
            write!(out, "{b:02x}").unwrap();
        }
    }
}

#[derive(Clone, Copy)]
enum Quoting {
    Text,
    Param,
    Alpn,
}

fn escaped(out: &mut String, data: &[u8], mode: Quoting) {
    for &b in data {
        match b {
            b',' | b'\\' if matches!(mode, Quoting::Alpn) => write!(out, r"\\\{b:03}").unwrap(),
            b'"' | b'\\' => write!(out, "\\{}", char::from(b)).unwrap(),
            b' ' | b';' if !matches!(mode, Quoting::Text) => {
                write!(out, "\\{}", char::from(b)).unwrap()
            }
            32..=126 => out.push(char::from(b)),
            _ => write!(out, "\\{b:03}").unwrap(),
        }
    }
}

fn strings(out: &mut String, mut data: &[u8], alpn: bool) -> Option<()> {
    while !data.is_empty() {
        let n = usize::from(data[0]);
        let (item, rest) = data[1..].split_at_checked(n)?;
        if alpn {
            escaped(out, item, Quoting::Alpn);
        } else {
            out.push('"');
            escaped(out, item, Quoting::Text);
            out.push('"');
        }
        if !rest.is_empty() {
            out.push(if alpn { ',' } else { ' ' });
        }
        data = rest;
    }
    Some(())
}

fn key(out: &mut String, code: u16) {
    const KEYS: [&str; 9] = [
        "mandatory",
        "alpn",
        "no-default-alpn",
        "port",
        "ipv4hint",
        "ech",
        "ipv6hint",
        "dohpath",
        "ohttp",
    ];
    if let Some(name) = KEYS.get(usize::from(code)) {
        out.push_str(name);
    } else if code != u16::MAX {
        write!(out, "key{code}").unwrap();
    }
}

pub(super) fn binding(
    out: &mut String,
    priority: u16,
    target: &impl domain::base::ToName,
    mut params: &[u8],
) -> Option<()> {
    write!(out, "{priority} {}", super::absolute(target)).ok()?;
    while !params.is_empty() {
        let header = params.get(..4)?;
        let code = word(header, 0);
        let (value, tail) = params[4..].split_at_checked(usize::from(word(header, 2)))?;
        params = tail;
        out.push(' ');
        key(out, code);
        out.push_str("=\"");
        match code {
            0 | 4 | 6 => {
                let width = match code {
                    0 => 2,
                    4 => 4,
                    _ => 16,
                };
                if !value.len().is_multiple_of(width) {
                    return None;
                }
                for (i, item) in value.chunks_exact(width).enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    match code {
                        0 => key(out, word(item, 0)),
                        4 => write!(out, "{}", Ipv4Addr::from(<[u8; 4]>::try_from(item).ok()?))
                            .ok()?,
                        _ => write!(out, "{}", Ipv6Addr::from(<[u8; 16]>::try_from(item).ok()?))
                            .ok()?,
                    }
                }
            }
            1 => strings(out, value, true)?,
            3 if value.len() == 2 => write!(out, "{}", word(value, 0)).ok()?,
            5 => STANDARD.encode_string(value, out),
            _ => escaped(out, value, Quoting::Param),
        }
        out.push('"');
    }
    Some(())
}

// Return false for records where zone presentation already matches.
pub(super) fn special(out: &mut String, kind: u16, data: &[u8]) -> Option<bool> {
    match kind {
        43 | 59 | 32768 | 32769 if data.len() >= 4 => {
            write!(out, "{} {} {} ", word(data, 0), data[2], data[3]).ok()?;
            hex(out, &data[4..], true);
        }
        44 if data.len() >= 2 => {
            write!(out, "{} {} ", data[0], data[1]).ok()?;
            hex(out, &data[2..], true);
        }
        52 if data.len() >= 3 => {
            write!(out, "{} {} {} ", data[0], data[1], data[2]).ok()?;
            hex(out, &data[3..], false);
        }
        16 | 99 => strings(out, data, false)?,
        108 | 109 => {
            for (i, b) in data.iter().enumerate() {
                if i != 0 {
                    out.push('-');
                }
                write!(out, "{b:02x}").ok()?;
            }
        }
        256 if data.len() >= 4 => {
            write!(out, "{} {} \"", word(data, 0), word(data, 2)).ok()?;
            for (b, dot) in crate::wire::uri_octets(&data[4..]) {
                if dot {
                    out.push('\\');
                }
                escaped(out, &[b], Quoting::Text);
            }
            out.push('"');
        }
        _ => return Some(false),
    }
    Some(true)
}

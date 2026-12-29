//! Presentation differences between domain's zone output and Go debug_print.
//! Only called for logging, after the DNS parser has checked the record.
use crate::{records::ttl, wire::word, zone::Spelling};
use base64::{Engine, engine::general_purpose::STANDARD};
use octseq::parse::Parser;
use std::{
    fmt::Write,
    net::{Ipv4Addr, Ipv6Addr},
};

const LOWER: &[u8; 16] = b"0123456789abcdef";
const UPPER: &[u8; 16] = b"0123456789ABCDEF";

pub(super) fn hex(out: &mut String, bytes: &[u8], upper: bool) {
    let table = if upper { UPPER } else { LOWER };
    out.reserve(bytes.len() * 2);
    for &b in bytes {
        out.push(table[usize::from(b >> 4)] as char);
        out.push(table[usize::from(b & 15)] as char);
    }
}

fn zone_hex(out: &mut String, bytes: &[u8], spelling: Option<&Spelling>, split: bool) {
    let mask = match spelling {
        Some(Spelling::CaseMask(bits)) => bits.as_ref(),
        _ => &[],
    };
    for (i, chunk) in bytes.chunks(512).enumerate() {
        if split {
            out.push(' ');
        }
        if i * 128 >= mask.len() {
            hex(out, chunk, false);
            continue;
        }
        for (j, block) in chunk.chunks(4).enumerate() {
            let mut flags = mask.get(i * 128 + j).copied().unwrap_or(0);
            for &b in block {
                for digit in [b >> 4, b & 15] {
                    let table = if flags & 1 == 0 { LOWER } else { UPPER };
                    out.push(table[usize::from(digit)] as char);
                    flags >>= 1;
                }
            }
        }
    }
    // Go splitN keeps an empty final segment at exact multiples.
    if split && bytes.len().is_multiple_of(512) {
        out.push(' ');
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

// Reorder only for debug_print, using the current answer's checked values.
// Discard a stale hint if its key set no longer matches the packet.
fn binding_order(mut params: &[u8], keys: &[u16], mandatory: &[u16]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(params.len());
    let mut by_key = std::collections::BTreeMap::new();
    while !params.is_empty() {
        let header = params.get(..4)?;
        let (field, tail) = params.split_at_checked(4 + usize::from(word(header, 2)))?;
        if by_key.insert(word(header, 0), field).is_some() {
            return None;
        }
        params = tail;
    }
    if keys.len() != by_key.len() {
        return None;
    }
    for key in keys {
        let field = by_key.remove(key)?;
        if *key == 0 && !mandatory.is_sorted() {
            let mut sorted = mandatory.to_vec();
            sorted.sort_unstable();
            if !sorted
                .into_iter()
                .flat_map(u16::to_be_bytes)
                .eq(field[4..].iter().copied())
            {
                return None;
            }
            out.extend_from_slice(&field[..4]);
            out.extend(mandatory.iter().copied().flat_map(u16::to_be_bytes));
        } else {
            out.extend_from_slice(field);
        }
    }
    Some(out)
}

pub(super) fn binding(
    out: &mut String,
    priority: u16,
    target: &impl domain::base::ToName,
    params: &[u8],
    spelling: Option<&Spelling>,
) -> Option<()> {
    let ordered = match spelling {
        Some(Spelling::Binding { keys, mandatory }) => binding_order(params, keys, mandatory),
        _ => None,
    };
    let mut params = ordered.as_deref().unwrap_or(params);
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

// An empty RR can lack names or addresses even after packing.
// Use Go's presentation of the default fields only for those exact
// layouts. Other records still go through the normal typed decoders.
pub(super) fn empty_extra(kind: u16, data: &[u8]) -> Option<&'static str> {
    if data.len() != crate::wire::extra::empty_len(kind)? || data.iter().any(|&v| v != 0) {
        return None;
    }
    Some(match kind {
        1..=5 | 7..=9 | 12 | 16 | 23 | 28 | 30 | 39 | 47 | 255 => "",
        6 => "  0 0 0 0 0",
        14 | 17 | 58 => " ",
        15 | 18 | 21 | 36 | 64 | 65 | 107 => "0 ",
        26 => "0  ",
        33 | 63 => "0 0 0 ",
        35 => "0 0 \"\" \"\" \"\" ",
        46 => "None 0 0 0 19700101000000 19700101000000 0  ",
        105 => "0",
        _ => return None,
    })
}

// The fixed fields were padded for display, but the absent final
// name is the empty string, distinct from the DNS root.
pub(super) fn missing_name(out: &mut String, kind: u16, data: &[u8]) -> Option<()> {
    match kind {
        15 | 18 | 21 | 36 | 64 | 65 | 107 => write!(out, "{} ", word(data, 0)).ok()?,
        26 => write!(out, "{}  ", word(data, 0)).ok()?,
        33 => write!(
            out,
            "{} {} {} ",
            word(data, 0),
            word(data, 2),
            word(data, 4)
        )
        .ok()?,
        35 => {
            write!(out, "{} {} ", word(data, 0), word(data, 2)).ok()?;
            strings(out, &data[4..], false)?;
            out.push(' ');
        }
        _ => return None,
    }
    Some(())
}

// Return false for records where zone presentation already matches.
pub(super) fn special(
    out: &mut String,
    kind: u16,
    data: &[u8],
    spelling: Option<&Spelling>,
) -> Option<bool> {
    if let (13 | 20, Some(Spelling::OversizedPair { second, .. })) = (kind, spelling) {
        let (&len, fields) = data.split_first()?;
        let (first, tail) = fields.split_at_checked(usize::from(len))?;
        if tail != [0] {
            return None;
        }
        out.push('"');
        escaped(out, first, Quoting::Text);
        out.push_str("\" \"");
        escaped(out, second, Quoting::Text);
        out.push('"');
        return Some(true);
    }
    match kind {
        10 => printable(out, data),
        18 | 21 | 26 | 36 | 58 | 107 => names(out, kind, data)?,
        19 | 27 => {
            let mut src = Parser::from_ref(data);
            for i in 0..if kind == 19 { 1 } else { 3 } {
                if i != 0 {
                    out.push(' ');
                }
                let len = src.parse_u8().ok()?;
                let field = src.parse_octets(usize::from(len)).ok()?;
                if let (19, Some(Spelling::X25 { address, .. })) = (kind, spelling) {
                    out.push_str(address);
                } else {
                    escaped(out, field, Quoting::Text);
                }
            }
            if src.remaining() != 0 {
                return None;
            }
        }
        23 | 30 => {
            let mut src = Parser::from_ref(data);
            name(out, &mut src)?;
            if kind == 30 {
                bitmap(out, src.peek_all())?;
            } else if src.remaining() != 0 {
                return None;
            }
        }
        24 | 46 => signature(out, data)?,
        25 | 57 if data.len() >= 4 => {
            write!(out, "{} {} {} ", word(data, 0), data[2], data[3]).ok()?;
            STANDARD.encode_string(&data[4..], out);
        }
        29 if data.len() == 16 => location(out, data)?,
        31 | 32 => hex(out, data, true),
        45 | 260 => {
            let fields = match spelling {
                Some(Spelling::AmtRelay(full))
                    if kind == 260 && data.len() == 2 && full.starts_with(data) =>
                {
                    full
                }
                _ => data,
            };
            gateway(out, kind, fields)?;
        }
        55 => hip(out, data, spelling)?,
        63 if data.len() >= 6 => {
            write!(out, "{} {} {} ", ttl(data, 0), data[4], data[5]).ok()?;
            zone_hex(out, &data[6..], spelling, false);
        }
        128 if data.is_empty() => {}
        37 if data.len() >= 5 => {
            let cert = word(data, 0);
            if let Some((_, name)) = crate::records::CERT_TYPES
                .iter()
                .find(|&&(id, _)| id == cert)
            {
                out.push_str(name);
            } else {
                write!(out, "{cert}").ok()?;
            }
            write!(out, " {} ", word(data, 2)).ok()?;
            if let Some(name) = super::algorithm(5, data[4]) {
                out.push_str(name);
            } else {
                write!(out, "{}", data[4]).ok()?;
            }
            out.push(' ');
            STANDARD.encode_string(&data[5..], out);
        }
        42 => prefixes(out, data)?,
        49 | 61 => STANDARD.encode_string(data, out),
        52 | 53 if data.len() >= 3 => {
            write!(out, "{} {} {}", data[0], data[1], data[2]).ok()?;
            if kind == 52 {
                out.push(' ');
            }
            zone_hex(out, &data[3..], spelling, kind == 53);
        }
        62 if data.len() >= 6 => {
            write!(out, "{} {}", ttl(data, 0), word(data, 4)).ok()?;
            bitmap(out, &data[6..])?;
        }
        101 | 102 if data.len() == 4 => write!(out, "{}", ttl(data, 0)).ok()?,
        104 | 106 if data.len() == 10 => {
            write!(out, "{} ", word(data, 0)).ok()?;
            for (i, pair) in data[2..].as_chunks::<2>().0.iter().enumerate() {
                if i != 0 {
                    out.push(':');
                }
                hex(out, pair, kind == 106);
            }
        }
        105 if data.len() == 2 => write!(out, "{}", word(data, 0)).ok()?,
        105 if data.len() == 6 => {
            write!(out, "{} {}", word(data, 0), Ipv4Addr::from(ttl(data, 2))).ok()?
        }
        43 | 59 | 32768 | 32769 if data.len() >= 4 => {
            write!(out, "{} {} {} ", word(data, 0), data[2], data[3]).ok()?;
            hex(out, &data[4..], true);
        }
        44 if data.len() >= 2 => {
            write!(out, "{} {} ", data[0], data[1]).ok()?;
            hex(out, &data[2..], true);
        }
        16 | 20 | 56 | 99 | 100 | 258 | 261 => {
            strings(out, data, false)?;
            if kind == 20
                && data
                    .first()
                    .is_some_and(|&n| usize::from(n) + 1 == data.len())
            {
                out.push_str(" \"\"");
            }
        }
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
            let target = match spelling {
                Some(Spelling::Uri(raw)) => raw.as_bytes(),
                _ => &data[4..],
            };
            quoted_octets(out, target);
        }
        _ => return Some(false),
    }
    Some(true)
}

pub(super) fn caa(out: &mut String, data: &[u8], spelling: Option<&Spelling>) -> Option<()> {
    let (tag, value) = crate::wire::extra::caa_fields(data)?;
    write!(out, "{} ", data[0]).ok()?;
    let value = if let Some(Spelling::LocalCaa { tag, value }) = spelling {
        out.push_str(tag);
        value.as_bytes()
    } else {
        escaped(out, tag, Quoting::Text);
        value
    };
    out.push_str(" \"");
    quoted_octets(out, value);
    Some(())
}

// Go presents CAA values and URI targets as escaped octet strings.
fn quoted_octets(out: &mut String, data: &[u8]) {
    for (b, dot) in crate::wire::escaped_octets(data) {
        if dot {
            out.push('\\');
        }
        escaped(out, &[b], Quoting::Text);
    }
    out.push('"');
}

// The generic zone parser does not interpret these RDATA formats. Bound
// every read by RDLENGTH and never follow pointers in unregistered data.
fn names(out: &mut String, kind: u16, data: &[u8]) -> Option<()> {
    let mut src = Parser::from_ref(data);
    if kind != 58 {
        write!(out, "{} ", src.parse_u16_be().ok()?).ok()?;
    }
    name(out, &mut src)?;
    if matches!(kind, 26 | 58) {
        out.push(' ');
        if src.remaining() != 0 {
            name(out, &mut src)?;
        }
    }
    (src.remaining() == 0).then_some(())
}

fn prefixes(out: &mut String, mut data: &[u8]) -> Option<()> {
    while !data.is_empty() {
        let header = data.get(..4)?;
        let family = word(header, 0);
        let (prefix, tail) = data[4..].split_at_checked(usize::from(header[3] & 127))?;
        if header[3] & 128 != 0 {
            out.push('!');
        }
        match family {
            1 if header[2] <= 32 && prefix.len() <= 4 => {
                let mut ip = [0; 4];
                ip[..prefix.len()].copy_from_slice(prefix);
                write!(out, "1:{}/{}", Ipv4Addr::from(ip), header[2]).ok()?;
            }
            2 if header[2] <= 128 && prefix.len() <= 16 => {
                let mut ip = [0; 16];
                ip[..prefix.len()].copy_from_slice(prefix);
                write!(out, "2:{}/{}", Ipv6Addr::from(ip), header[2]).ok()?;
            }
            _ => return None,
        }
        data = tail;
        if !data.is_empty() {
            out.push(' ');
        }
    }
    Some(())
}

pub(super) fn bitmap(out: &mut String, data: &[u8]) -> Option<()> {
    crate::wire::extra::windows(data, |window, block| {
        for (idx, b) in block.iter().enumerate() {
            for bit in 0..8 {
                if b & (128 >> bit) != 0 {
                    let kind = u16::from_be_bytes([window, (idx * 8 + bit) as u8]);
                    write!(out, " {}", super::type_name(kind)).unwrap();
                }
            }
        }
    })
}

// Preserve printable bytes without allowing binary RDATA to insert log lines.
fn printable(out: &mut String, bytes: &[u8]) {
    for &byte in bytes {
        if (32..=126).contains(&byte) {
            out.push(char::from(byte));
        } else {
            write!(out, "\\{byte:03}").unwrap();
        }
    }
}

fn name(out: &mut String, src: &mut Parser<'_, [u8]>) -> Option<()> {
    let value = domain::base::Name::parse(src).ok()?;
    write!(out, "{}", super::absolute(&value)).ok()?;
    Some(())
}

fn signature(out: &mut String, data: &[u8]) -> Option<()> {
    data.get(..18)?;
    write!(
        out,
        "{} {} {} {} ",
        super::type_name(word(data, 0)),
        data[2],
        data[3],
        ttl(data, 4)
    )
    .ok()?;
    for pos in [8, 12] {
        let stamp = jiff::Timestamp::from_second(i64::from(ttl(data, pos))).ok()?;
        write!(out, "{} ", stamp.strftime("%Y%m%d%H%M%S")).ok()?;
    }
    write!(out, "{} ", word(data, 16)).ok()?;
    let mut src = Parser::from_ref(&data[18..]);
    name(out, &mut src)?;
    out.push(' ');
    STANDARD.encode_string(src.peek_all(), out);
    Some(())
}

fn hip(out: &mut String, data: &[u8], spelling: Option<&Spelling>) -> Option<()> {
    let mut src = Parser::from_ref(data);
    let hit = src.parse_u8().ok()?;
    let alg = src.parse_u8().ok()?;
    let key = src.parse_u16_be().ok()?;
    write!(out, "{alg} ").ok()?;
    zone_hex(
        out,
        src.parse_octets(usize::from(hit)).ok()?,
        spelling,
        false,
    );
    out.push(' ');
    STANDARD.encode_string(src.parse_octets(usize::from(key)).ok()?, out);
    while src.remaining() != 0 {
        out.push(' ');
        name(out, &mut src)?;
    }
    Some(())
}

fn gateway(out: &mut String, kind: u16, data: &[u8]) -> Option<()> {
    let mut src = Parser::from_ref(data);
    let precedence = src.parse_u8().ok()?;
    let code = src.parse_u8().ok()?;
    let family = if kind == 260 {
        write!(out, "{precedence} {} {} ", code >> 7, code & 127).ok()?;
        code & 127
    } else {
        let alg = src.parse_u8().ok()?;
        write!(out, "{precedence} {code} {alg} ").ok()?;
        code
    };
    if src.remaining() == 0 {
        // Short wire records have no presentation data, including after a disk restore.
        match family {
            1 | 2 => out.push_str("<nil>"),
            3 => {}
            _ => out.push('.'),
        }
        if kind == 45 {
            out.push(' ');
        }
        return Some(());
    }
    match family {
        0 => out.push('.'),
        1 => write!(out, "{}", Ipv4Addr::from(src.parse_u32_be().ok()?)).ok()?,
        2 => {
            let mut ip = [0; 16];
            src.parse_buf(&mut ip).ok()?;
            write!(
                out,
                "{}",
                std::net::IpAddr::V6(Ipv6Addr::from(ip)).to_canonical()
            )
            .ok()?;
        }
        3 => name(out, &mut src)?,
        _ if kind == 45 => out.push('.'),
        _ => return None,
    }
    if kind == 45 {
        out.push(' ');
        STANDARD.encode_string(src.peek_all(), out);
    } else if src.remaining() != 0 {
        return None;
    }
    Some(())
}

// RFC 1876 encodes angles in thousandths of an arcsecond and lengths in cm.
fn location(out: &mut String, data: &[u8]) -> Option<()> {
    for (pos, positive, negative) in [(4, 'N', 'S'), (8, 'E', 'W')] {
        let value = ttl(data, pos);
        let angle = value.abs_diff(1 << 31);
        let direction = if value > 1 << 31 { positive } else { negative };
        write!(
            out,
            "{:02} {:02} {}.{:03} {direction} ",
            angle / 3_600_000,
            angle / 60_000 % 60,
            angle / 1000 % 60,
            angle % 1000
        )
        .ok()?;
    }
    let altitude = i64::from(ttl(data, 12)) - 10_000_000;
    if altitude % 100 == 0 {
        write!(out, "{}m", altitude / 100).ok()?;
    } else {
        write!(out, "{:.2}m", altitude as f64 / 100.0).ok()?;
    }
    for b in &data[1..4] {
        let (mantissa, exponent) = (b >> 4, b & 15);
        if exponent < 2 {
            write!(out, " 0.{:02}m", mantissa * 10u8.pow(u32::from(exponent))).ok()?;
        } else {
            write!(out, " {mantissa}").ok()?;
            out.extend(std::iter::repeat_n('0', usize::from(exponent - 2)));
            out.push('m');
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_tables_cover_every_octet() {
        let data: Vec<_> = (0..=u8::MAX).collect();
        let expected: String = data.iter().map(|b| format!("{b:02x}")).collect();
        let mut rendered = String::new();
        hex(&mut rendered, &data, false);
        assert_eq!(rendered, expected);
        rendered.clear();
        hex(&mut rendered, &data, true);
        assert_eq!(rendered, expected.to_ascii_uppercase());
    }

    #[test]
    fn zone_hex_preserves_case_across_smimea_chunks() {
        for size in [0, 1, 511, 512, 513, 1024, 1025] {
            let bytes = vec![0xab; size];
            let mut mask = vec![0; size.div_ceil(4)];
            let mut expected = "ab".repeat(size);
            for digit in [0, 7, 1023, 1024, 2049] {
                if digit < expected.len() {
                    mask[digit / 8] |= 1 << (digit % 8);
                    expected[digit..=digit].make_ascii_uppercase();
                }
            }
            let spelling = Spelling::CaseMask(mask.into_boxed_slice());
            let mut plain = String::new();
            zone_hex(&mut plain, &bytes, Some(&spelling), false);
            assert_eq!(plain, expected);
            for i in (0..=size / 512).rev() {
                expected.insert(i * 1024, ' ');
            }
            let mut split = String::new();
            zone_hex(&mut split, &bytes, Some(&spelling), true);
            assert_eq!(split, expected);
        }
    }

    #[test]
    fn legacy_log_fields_stay_in_the_record() {
        // Length-prefixed fields, missing names, compression pointers in
        // uncompressed names and malformed type bitmaps.
        for (kind, raw) in [
            (19, &[255, 1][..]),
            (23, &[192, 12]),
            (24, &[0; 18]),
            (27, &[1, b'0', 0]),
            (30, &[0, 0, 33]),
            (30, &[0, 1, 1, 128, 1, 1, 128]),
            (30, &[0, 1, 1, 128, 0, 1, 128]),
            (45, &[1, 2, 1, 0]),
            (46, &[0; 17]),
            (55, &[1, 2, 255, 255, 1]),
            (55, &[0, 2, 0, 0, 192, 12]),
            (260, &[42, 3, 1]),
            (260, &[42, 0, 0]),
        ] {
            assert_eq!(special(&mut String::new(), kind, raw, None), None, "{kind}");
        }
        for (kind, raw) in [(10, &b"a\n\xff"[..]), (19, b"\x03a\n\xff")] {
            let mut value = String::new();
            assert_eq!(special(&mut value, kind, raw, None), Some(true));
            assert_eq!(value, r"a\010\255");
        }
    }
}

//! Convert presentation formats without a native zonefile scanner to
//! uncompressed RFC 3597 data at load time. Leave the header, owner, class
//! and TTL in the original parser so omitted fields keep their normal scope.
mod binding;
pub(super) use binding::binding_order;
mod legacy;
use super::source::next_field;
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use domain::{
    base::rdata::ComposeRecordData,
    zonefile::inplace::{Entry, Zonefile},
};
use std::{fmt::Write, net::Ipv4Addr};

// Check a final owner without adding a placeholder record to the zone.
pub(super) fn validate_owner(parser: &Zonefile, owner: &str) -> Result<()> {
    legacy::name(parser, owner, &mut Vec::new())
}

fn field<'a>(input: &mut &'a str) -> Result<&'a str> {
    next_field(input).context("missing DNS field")
}

fn number(input: &str) -> Result<u16> {
    ensure!(input.bytes().all(|b| b.is_ascii_digit()), "invalid number");
    Ok(input.parse()?)
}

// Reuse the zone parser for wire-equivalent data, including character
// strings, escaped labels and relative names in the active origin.
fn equivalent(parser: &Zonefile, kind: &str, input: &str) -> Result<Vec<u8>> {
    let mut zone = Zonefile::new();
    if let Ok(origin) = parser.origin() {
        zone.set_origin(origin);
    }
    zone.extend_from_slice(format!(". 0 IN {kind} {input}\n").as_bytes());
    let Some(Entry::Record(rr)) = zone.next_entry()? else {
        bail!("missing record data")
    };
    ensure!(zone.next_entry()?.is_none(), "unexpected extra data");
    ensure!(
        !matches!(rr.data(), domain::rdata::ZoneRecordData::Unknown(_)),
        "unexpected raw record"
    );
    let mut bytes = Vec::new();
    rr.data().compose_rdata(&mut bytes)?;
    Ok(bytes)
}

fn hex(input: &str, separator: char, width: usize, size: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for component in input.split(separator) {
        ensure!(
            component.len() == width && component.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid hexadecimal component"
        );
        for pair in component.as_bytes().as_chunks::<2>().0 {
            out.push(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?);
        }
    }
    ensure!(out.len() == size, "invalid address length");
    Ok(out)
}

fn prefix(value: &str, out: &mut Vec<u8>) -> Result<()> {
    let (family, cidr) = value.split_once(':').context("invalid APL entry")?;
    let negative = family.starts_with('!');
    let family = number(family.strip_prefix('!').unwrap_or(family))?;
    let net: ipnet::IpNet = cidr.parse()?;
    ensure!(net.addr() == net.network(), "unexpected host bits in APL");
    let bytes = match (family, net) {
        (1, ipnet::IpNet::V4(ip)) => ip.addr().octets().to_vec(),
        (2, ipnet::IpNet::V6(ip)) => ip.addr().octets().to_vec(),
        _ => bail!("wrong APL address family"),
    };
    let n = bytes.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    out.extend(family.to_be_bytes());
    out.extend([net.prefix_len(), (u8::from(negative) << 7) | n as u8]);
    out.extend_from_slice(&bytes[..n]);
    Ok(())
}

// Go splits a long segment after decoding escapes. Do not split a \DDD
// sequence at the 255-octet boundary or lose explicitly empty strings.
fn character_strings(input: &str) -> Result<Vec<u8>> {
    Ok(string_chunks(input, usize::from(u16::MAX))?.0)
}

// Track escape costs separately for the first chunk and all later
// chunks. HINFO and ISDN apply the packer's source limit per field.
fn string_chunks(input: &str, limit: usize) -> Result<(Vec<u8>, [usize; 2])> {
    let mut extra = [0; 2];
    let mut out = Vec::new();
    let mut tail = input.as_bytes();
    while !tail.is_empty() {
        if tail[0].is_ascii_whitespace() {
            tail = &tail[1..];
            continue;
        }
        let quoted = tail[0] == b'"';
        if quoted {
            tail = &tail[1..];
        }
        let mut end = 0;
        while let Some(&byte) = tail.get(end) {
            if byte == b'\\' {
                ensure!(end + 1 < tail.len(), "dangling escape");
                end += 2;
            } else if byte == b'"' || (!quoted && byte.is_ascii_whitespace()) {
                break;
            } else {
                end += 1;
            }
        }
        // Every segment, including an empty one, needs a length byte.
        ensure!(out.len() < limit, "record data too long");
        let mut start = out.len();
        out.push(0);
        let mut raw = &tail[..end];
        let mut before = raw.len();
        while let Some((byte, _)) = crate::wire::next_octet(&mut raw) {
            let bytes = if out[start] == 255 { 2 } else { 1 };
            ensure!(out.len() + bytes <= limit, "record data too long");
            if bytes == 2 {
                start = out.len();
                out.push(0);
            }
            extra[usize::from(start != 0)] += before - raw.len() - 1;
            before = raw.len();
            out[start] += 1;
            out.push(byte);
        }
        tail = &tail[end..];
        if quoted {
            tail = tail
                .strip_prefix(b"\"")
                .context("unterminated quoted field")?;
        }
    }
    ensure!(!out.is_empty(), "missing string");
    Ok((out, extra))
}

fn hinfo_or_isdn(input: &str) -> Result<(Vec<u8>, Option<super::Spelling>)> {
    // These chunks are temporary. Each input byte can produce at most
    // one decoded byte and one length byte. Enforce RDLENGTH only on
    // the actual wire representation, as we do for a long X25 field.
    let (mut out, [first_extra, second_extra]) =
        string_chunks(input, input.len().saturating_mul(2))?;
    let first_end = usize::from(out[0]) + 1;
    if out.len() == first_end {
        // Split a single quoted field before unescaping decimal octets:
        // a literal space separates address from subaddress, but \032 does not.
        let token = input.trim();
        let raw = token
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(token);
        let mut parts = raw.split_whitespace();
        if let (Some(first), Some(next)) = (parts.next(), parts.next()) {
            let rest = std::iter::once(next)
                .chain(parts)
                .collect::<Vec<_>>()
                .join(" ");
            out.clear();
            for part in [first, rest.as_str()] {
                let start = out.len();
                out.push(0);
                out.extend(crate::wire::escaped_octets(part.as_bytes()).map(|(byte, _)| byte));
                out[start] = u8::try_from(out.len() - start - 1)?;
            }
        } else {
            out.push(0);
        }
        return Ok((out, None));
    }
    // Reuse the chunk lengths as separators. In particular, a run of
    // empty strings must not allocate a vector of slices per token.
    let mut pos = first_end + 1 + usize::from(out[first_end]);
    while pos < out.len() {
        let n = usize::from(out[pos]);
        out[pos] = b' ';
        pos += 1 + n;
    }
    if let Ok(n) = u8::try_from(out.len() - first_end - 1) {
        out[first_end] = n;
        return Ok((out, None));
    }
    // Never send the empty placeholder or write it to a snapshot.
    out[first_end] = 0;
    let sub = out.split_off(first_end + 1);
    out.shrink_to_fit();
    Ok((
        out,
        Some(super::Spelling::OversizedPair {
            second: sub.into_boxed_slice(),
            first_extra,
            second_extra,
        }),
    ))
}

pub(super) struct Encoded {
    pub text: String,
    pub spelling: Option<super::Spelling>,
}

pub(super) fn encode(parser: &Zonefile, kind: &str, mut input: &str) -> Result<Option<Encoded>> {
    // Preserve literal CR and LF for URI and CAA byte counts and for Go's
    // whitespace split of a single HINFO or ISDN field.
    if input.contains(['\r', '\n'])
        && !kind.eq_ignore_ascii_case("URI")
        && !kind.eq_ignore_ascii_case("CAA")
        && !kind.eq_ignore_ascii_case("HINFO")
        && !kind.eq_ignore_ascii_case("ISDN")
    {
        return encode(parser, kind, &super::source::escape_breaks(input));
    }
    // Avoid allocating a temporary string for every ordinary A or AAAA.
    let mut buf = [0; 8];
    let Some(name) = buf.get_mut(..kind.len()) else {
        return Ok(None);
    };
    name.copy_from_slice(kind.as_bytes());
    name.make_ascii_uppercase();
    let code: u16 = match std::str::from_utf8(name)? {
        "TXT" if input.len() > 255 => 16,
        "HINFO" => 13,
        "X25" => 19,
        "NSAP-PTR" => 23,
        "SIG" => 24,
        "KEY" => 25,
        "GPOS" => 27,
        "LOC" => 29,
        "NXT" => 30,
        "EID" => 31,
        "NIMLOC" => 32,
        "HIP" => 55,
        "RKEY" => 57,
        "AMTRELAY" => 260,
        "AFSDB" => 18,
        "ISDN" => 20,
        "RT" => 21,
        "PX" => 26,
        "KX" => 36,
        "CERT" => 37,
        "APL" => 42,
        "DHCID" => 49,
        "SMIMEA" => 53,
        "NINFO" => 56,
        "TALINK" => 58,
        "CSYNC" => 62,
        "SVCB" => 64,
        "HTTPS" => 65,
        "SPF" => 99,
        "UINFO" => 100,
        "UID" => 101,
        "GID" => 102,
        "NID" => 104,
        "L32" => 105,
        "L64" => 106,
        "LP" => 107,
        "EUI48" => 108,
        "EUI64" => 109,
        "URI" => 256,
        "CAA" => 257,
        "AVC" => 258,
        "RESINFO" => 261,
        "TA" => 32768,
        "DLV" => 32769,
        _ => return Ok(None),
    };
    // Leave existing generic syntax to the RFC 3597 scanner.
    let mut peek = input;
    if next_field(&mut peek) == Some(r"\#") {
        return Ok(None);
    }
    let mut data = Vec::new();
    let mut spelling = None;
    match code {
        19 => {
            let addr = field(&mut input)?;
            ensure!(next_field(&mut input).is_none(), "unexpected X25 field");
            // Go accepts one unquoted token. Check the entire spelling,
            // including bytes after an oversized prefix. A trailing escape
            // contributes to the source length but emits no octet.
            let mut raw = addr.as_bytes();
            data.push(0);
            while !raw.is_empty() {
                ensure!(raw[0] != b'"', "expected an unquoted X25 address");
                let Some((byte, _)) = crate::wire::next_octet(&mut raw) else {
                    break;
                };
                if data.len() <= 256 {
                    data.push(byte);
                }
            }
            // Only the packer imposes the limit after unescaping. Keep
            // the length octet in memory so the UDP budget can remove
            // this record. A retained oversized field fails packing.
            let oversized = data.len() > 256;
            if oversized {
                data.truncate(1);
            } else {
                data[0] = (data.len() - 1) as u8;
            }
            if oversized || addr.bytes().any(|b| b == b'\\' || !(32..=126).contains(&b)) {
                spelling = Some(super::Spelling::X25 {
                    address: addr.into(),
                    oversized,
                });
            }
        }
        23 | 27 | 29 | 31 | 32 | 55 => data = legacy::encode(parser, code, input)?,
        260 => {
            data = legacy::encode(parser, code, input)?;
            // Match main's AMTRELAY packer, which switches on the whole
            // gateway byte. Do this only for local presentation records.
            if data[1] & 0x80 != 0 && data.len() > 2 {
                let header = data[..2].to_vec();
                spelling = Some(super::Spelling::AmtRelay(data.into_boxed_slice()));
                data = header;
            }
        }
        24 => data = equivalent(parser, "RRSIG", input)?,
        25 | 57 => data = equivalent(parser, "DNSKEY", input)?,
        30 => {
            legacy::name(parser, field(&mut input)?, &mut data)?;
            let bitmap = equivalent(parser, "NSEC", &format!(". {input}"))?;
            data.extend_from_slice(&bitmap[1..]);
        }
        13 | 20 => (data, spelling) = hinfo_or_isdn(input)?,
        18 | 21 | 26 | 36 | 58 | 107 => {
            if code != 58 {
                data.extend(number(field(&mut input)?)?.to_be_bytes());
            }
            for _ in 0..if matches!(code, 26 | 58) { 2 } else { 1 } {
                legacy::name(parser, field(&mut input)?, &mut data)?;
            }
            ensure!(next_field(&mut input).is_none(), "unexpected name field");
        }
        37 | 49 => {
            if code == 37 {
                let cert = field(&mut input)?;
                let id = match crate::records::CERT_TYPES
                    .iter()
                    .find(|(_, name)| *name == cert)
                {
                    Some(&(value, _)) => value,
                    None => number(cert)?,
                };
                data.extend(id.to_be_bytes());
                data.extend(number(field(&mut input)?)?.to_be_bytes());
                let algo = field(&mut input)?;
                data.push(
                    match crate::records::ALGORITHMS
                        .iter()
                        .find(|(_, name)| *name == algo)
                    {
                        Some(&(value, _)) => value,
                        None => u8::try_from(number(algo)?)?,
                    },
                );
            }
            let mut encoded = String::new();
            while let Some(part) = next_field(&mut input) {
                encoded.push_str(part);
            }
            STANDARD.decode_vec(encoded, &mut data)?;
        }
        42 => {
            while let Some(part) = next_field(&mut input) {
                prefix(part, &mut data)?;
            }
        }
        53 => data = equivalent(parser, "TLSA", input)?,
        16 | 56 | 99 | 100 | 258 | 261 => {
            data = character_strings(input)?;
            if code == 100 {
                data.truncate(usize::from(*data.first().context("missing UINFO")?) + 1);
            }
        }
        62 => {
            let serial = field(&mut input)?;
            ensure!(serial.bytes().all(|b| b.is_ascii_digit()), "invalid serial");
            data.extend(serial.parse::<u32>()?.to_be_bytes());
            data.extend(number(field(&mut input)?)?.to_be_bytes());
            let mut peek = input;
            if next_field(&mut peek).is_some() {
                let bitmap = equivalent(parser, "NSEC", &format!(". {input}"))?;
                // Skip the root next-domain name.
                data.extend_from_slice(&bitmap[1..]);
            }
        }
        64 | 65 => {
            let Some(bytes) = binding::encode(parser, kind, input)? else {
                return Ok(None);
            };
            data = bytes;
        }
        101 | 102 => {
            let id = field(&mut input)?;
            ensure!(
                id.bytes().all(|b| b.is_ascii_digit()),
                "invalid user or group ID"
            );
            data.extend(id.parse::<u32>()?.to_be_bytes());
            ensure!(next_field(&mut input).is_none(), "unexpected ID field");
        }
        104..=106 | 108 | 109 => {
            if code <= 106 {
                data.extend(number(field(&mut input)?)?.to_be_bytes());
            }
            let addr = field(&mut input)?;
            match code {
                104 | 106 => data.extend(hex(addr, ':', 4, 8)?),
                105 => data.extend(addr.parse::<Ipv4Addr>()?.octets()),
                _ => data.extend(hex(addr, '-', 2, if code == 108 { 6 } else { 8 })?),
            }
            ensure!(next_field(&mut input).is_none(), "unexpected address field");
        }
        257 => {
            data.push(u8::try_from(number(field(&mut input)?)?)?);
            let tag = field(&mut input)?;
            ensure!(!tag.starts_with('"'), "quoted CAA tag");
            let label = character_strings(tag)?;
            ensure!(
                label.len() == 1 + usize::from(label[0]),
                "expected one CAA tag"
            );
            data.extend_from_slice(&label);
            let target = character_strings(input)?;
            ensure!(
                target.len() == 1 + usize::from(target[0]),
                "expected one CAA value"
            );
            data.extend_from_slice(&target[1..]);
            // Keep the source spelling for debug_print. The wire value
            // already has the zone scanner's escapes removed.
            if tag.contains('\\') || !tag.is_ascii() || input.contains('\\') {
                let token = field(&mut input)?;
                let value = token
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or(token);
                spelling = Some(super::Spelling::LocalCaa {
                    tag: tag.into(),
                    value: value.into(),
                });
            }
        }
        256 => {
            for _ in 0..2 {
                data.extend(number(field(&mut input)?)?.to_be_bytes());
            }
            let target = character_strings(input)?;
            let (&n, text) = target.split_first().context("missing URI target")?;
            ensure!(usize::from(n) == text.len(), "expected one URI target");
            data.extend_from_slice(text);
            if input.contains('\\') {
                let token = field(&mut input)?;
                let raw = token
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or(token);
                // Retain the escaped token only when it represents this
                // exact target. The log formatter will escape it once.
                if crate::wire::escaped_octets(raw.as_bytes())
                    .map(|(b, _)| b)
                    .eq(text.iter().copied())
                {
                    spelling = Some(super::Spelling::Uri(raw.into()));
                }
            }
        }
        32768 | 32769 => data = equivalent(parser, "DS", input)?,
        _ => unreachable!(),
    }
    ensure!(data.len() <= usize::from(u16::MAX), "record data too long");
    let mut text = format!(r"TYPE{code} \# {} ", data.len());
    for b in data {
        write!(&mut text, "{b:02x}")?;
    }
    Ok(Some(Encoded { text, spelling }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn even_empty_strings_charge_their_length_byte() {
        let mut text = r#""""#.repeat(65535);
        assert_eq!(character_strings(&text).unwrap().len(), 65535);
        text.push_str(r#""""#);
        assert!(character_strings(&text).is_err());
        assert!(encode(&Zonefile::new(), "UINFO", &text).is_err());
        let (wire, spelling) = hinfo_or_isdn(&text).unwrap();
        assert_eq!(wire, [0, 0]);
        let Some(super::super::Spelling::OversizedPair { second, .. }) = spelling else {
            panic!("missing joined field");
        };
        assert_eq!(second.len(), 65534);
        assert!(second.iter().all(|&byte| byte == b' '));
    }
}

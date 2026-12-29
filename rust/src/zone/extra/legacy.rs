//! DNS location, address and host identity record presentation formats.
use super::{equivalent, field, next_field, number};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use domain::zonefile::inplace::Zonefile;
use std::net::IpAddr;

pub(super) fn name(parser: &Zonefile, value: &str, out: &mut Vec<u8>) -> Result<()> {
    if value == "@" {
        out.extend_from_slice(parser.origin().context("missing DNS origin")?.as_slice());
    } else {
        out.extend(equivalent(parser, "NS", value)?);
    }
    Ok(())
}

fn blob(encoded: &str) -> Result<Vec<u8>> {
    ensure!(
        encoded.len().is_multiple_of(2) && encoded.bytes().all(|c| c.is_ascii_hexdigit()),
        "invalid hexadecimal record data"
    );
    encoded
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| Ok(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?))
        .collect()
}

// RFC 1876 uses thousandths of an arc second with an unsigned offset.
fn coordinate(input: &mut &str, north: bool) -> Result<u32> {
    let (positive, negative, max) = if north {
        ("N", "S", 90)
    } else {
        ("E", "W", 180)
    };
    let degrees = u32::from(number(field(input)?)?);
    ensure!(degrees <= max, "out of range LOC degrees");
    let mut angle = degrees * 3_600_000;
    let mut direction = field(input)?;
    if !direction.eq_ignore_ascii_case(positive) && !direction.eq_ignore_ascii_case(negative) {
        let minutes = u32::from(number(direction)?);
        let seconds = field(input)?.parse::<f64>()?;
        ensure!(
            minutes < 60 && (0.0..60.0).contains(&seconds),
            "invalid LOC minutes or seconds"
        );
        angle += minutes * 60_000 + (seconds * 1000.0) as u32;
        direction = field(input)?;
    }
    if direction.eq_ignore_ascii_case(positive) {
        Ok((1 << 31) + angle)
    } else {
        ensure!(
            direction.eq_ignore_ascii_case(negative),
            "invalid LOC direction"
        );
        Ok((1 << 31) - angle)
    }
}

fn precision(text: &str) -> Result<u8> {
    let s = text.strip_suffix(['m', 'M']).unwrap_or(text);
    let (integer, fraction) = match s.split_once('.') {
        Some((m, f)) => {
            ensure!(
                (1..=2).contains(&f.len()) && f.bytes().all(|b| b.is_ascii_digit()),
                "invalid LOC centimeters"
            );
            (
                if m.is_empty() { "0" } else { m },
                f.parse::<u64>()? * if f.len() == 1 { 10 } else { 1 },
            )
        }
        None => (s, 0),
    };
    ensure!(
        integer.bytes().all(|b| b.is_ascii_digit()),
        "invalid LOC meters"
    );
    let meters = integer.parse::<u64>()?;
    ensure!(
        meters < 90_000_000 || (meters == 90_000_000 && fraction == 0),
        "out of range LOC precision"
    );
    let mut cm = meters * 100 + fraction;
    let mut exp = 0;
    while cm >= 10 {
        cm /= 10;
        exp += 1;
    }
    Ok(((cm as u8) << 4) | exp)
}

pub(super) fn encode(parser: &Zonefile, code: u16, mut input: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    match code {
        19 => {
            let addr = field(&mut input)?;
            ensure!(!addr.starts_with('"'), "expected an unquoted X25 address");
            let bytes = super::character_strings(addr)?;
            ensure!(
                usize::from(bytes[0]) + 1 == bytes.len(),
                "X25 address too long"
            );
            out = bytes;
        }
        23 => name(parser, field(&mut input)?, &mut out)?,
        27 => {
            for _ in 0..3 {
                let v = field(&mut input)?;
                ensure!(v.parse::<f64>()?.is_finite(), "invalid GPOS coordinate");
                out.push(u8::try_from(v.len())?);
                out.extend_from_slice(v.as_bytes());
            }
        }
        29 => {
            let lat = coordinate(&mut input, true)?;
            let lon = coordinate(&mut input, false)?;
            let elevation = field(&mut input)?;
            let m = elevation
                .strip_suffix(['m', 'M'])
                .unwrap_or(elevation)
                .parse::<f64>()?;
            let cm = (m * 100.0 + 10_000_000.0).round();
            ensure!(
                (0.0..=f64::from(u32::MAX)).contains(&cm),
                "out of range LOC elevation"
            );
            let mut format = [0, 0x12, 0x16, 0x13];
            for value in &mut format[1..] {
                let Some(v) = next_field(&mut input) else {
                    break;
                };
                *value = precision(v)?;
            }
            out.extend(format);
            for v in [lat, lon, cm as u32] {
                out.extend(v.to_be_bytes());
            }
        }
        31 | 32 => {
            let mut text = String::new();
            while let Some(part) = next_field(&mut input) {
                text.push_str(part);
            }
            out = blob(&text)?;
        }
        55 => {
            let algorithm = u8::try_from(number(field(&mut input)?)?)?;
            let hit = blob(field(&mut input)?)?;
            let key = STANDARD.decode(field(&mut input)?)?;
            out.extend([u8::try_from(hit.len())?, algorithm]);
            out.extend(u16::try_from(key.len())?.to_be_bytes());
            out.extend(hit);
            out.extend(key);
            while let Some(server) = next_field(&mut input) {
                name(parser, server, &mut out)?;
                ensure!(out.len() <= usize::from(u16::MAX), "HIP record too long");
            }
        }
        260 => {
            let priority = u8::try_from(number(field(&mut input)?)?)?;
            let discovery = match field(&mut input)? {
                "0" => 0,
                "1" => 128,
                _ => bail!("invalid AMTRELAY discovery flag"),
            };
            let kind = u8::try_from(number(field(&mut input)?)?)?;
            let target = field(&mut input)?;
            out.extend([priority, discovery | kind]);
            // The text parser uses the low seven bits, even if the
            // numeric gateway type already contains the discovery bit.
            match kind & 127 {
                0 => ensure!(target == ".", "expected empty AMTRELAY gateway"),
                1 | 2 => match (kind & 127, target.parse::<IpAddr>()?.to_canonical()) {
                    (1, IpAddr::V4(ip)) => out.extend(ip.octets()),
                    (2, IpAddr::V6(ip)) => out.extend(ip.octets()),
                    _ => bail!("AMTRELAY gateway family mismatch"),
                },
                3 => name(parser, target, &mut out)?,
                _ => {} // Go accepts reserved types without interpreting the token.
            }
        }
        _ => bail!("unknown record type"),
    }
    ensure!(next_field(&mut input).is_none(), "unexpected record field");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn discovery_retains_the_relay() {
        let zone = Zonefile::new();
        for (input, expected) in [
            ("1 1 0 .", vec![1, 128]),
            ("2 1 1 192.0.2.1", vec![2, 129, 192, 0, 2, 1]),
            (
                "3 1 2 2001:db8::1",
                [
                    vec![3, 130],
                    "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets().to_vec(),
                ]
                .concat(),
            ),
            ("4 1 3 h.", vec![4, 131, 1, b'h', 0]),
        ] {
            assert_eq!(encode(&zone, 260, input).unwrap(), expected);
        }
    }
}

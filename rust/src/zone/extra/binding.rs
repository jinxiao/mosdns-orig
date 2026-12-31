//! Go accepts two layers of escaping in an ALPN list. The zone scanner
//! handles ordinary lists, but does not implement escaped protocol IDs.
use super::{equivalent, field, next_field};
use anyhow::{Context, Result, bail, ensure};
use domain::zonefile::inplace::Zonefile;
use octseq::parse::Parser;

// Sorting is required on the wire. Keep only key numbers for the few
// local records whose debug output needs a different order.
pub(in crate::zone) fn binding_order(mut fields: &str) -> Option<crate::zone::Spelling> {
    let key = |s: &str| {
        s.parse::<domain::base::iana::SvcParamKey>()
            .ok()
            .map(|k| k.to_int())
    };
    if next_field(&mut fields)? == r"\#" {
        return None;
    }
    next_field(&mut fields)?;
    let mut keys = smallvec::SmallVec::<[u16; 8]>::new();
    let mut mandatory = smallvec::SmallVec::<[u16; 8]>::new();
    while let Some(token) = next_field(&mut fields) {
        let (name, value) = token.split_once('=').unwrap_or((token, ""));
        let code = key(name)?;
        keys.push(code);
        if code == 0 {
            for name in value.trim_matches('"').split(',') {
                mandatory.push(key(name)?);
            }
        }
    }
    if keys.is_sorted() && mandatory.is_sorted() {
        return None;
    }
    Some(crate::zone::Spelling::Binding {
        keys: keys.into_boxed_slice(),
        mandatory: mandatory.into_boxed_slice(),
    })
}

fn protocols(value: &str) -> Result<Vec<u8>> {
    let text = if let Some(rest) = value.strip_prefix('"') {
        rest.strip_suffix('"').context("unterminated ALPN value")?
    } else {
        value
    };
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let mut raw = text.as_bytes();
    let mut out = vec![0u8];
    let mut start = 0;
    while !raw.is_empty() {
        ensure!(raw[0] != b'"', "unexpected ALPN quote");
        let mut b = crate::wire::next_octet(&mut raw)
            .context("dangling ALPN escape")?
            .0;
        ensure!(out.len() < usize::from(u16::MAX), "ALPN list too long");
        if b == b',' {
            ensure!(out[start] != 0, "empty ALPN identifier");
            start = out.len();
            out.push(0);
            continue;
        }
        if b == b'\\' {
            b = crate::wire::next_octet(&mut raw)
                .context("dangling ALPN list escape")?
                .0;
            ensure!(matches!(b, b',' | b'\\'), "invalid ALPN list escape");
        }
        out[start] = out[start]
            .checked_add(1)
            .context("ALPN identifier too long")?;
        out.push(b);
    }
    ensure!(out[start] != 0, "empty ALPN identifier");
    Ok(out)
}

pub(super) fn encode(parser: &Zonefile, kind: &str, input: &str) -> Result<Option<Vec<u8>>> {
    let mut fields = input;
    field(&mut fields)?;
    field(&mut fields)?;
    while let Some(token) = next_field(&mut fields) {
        let (key, value) = token.split_once('=').unwrap_or((token, ""));
        if key != "alpn" {
            continue;
        }
        let raw = value
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(value);
        if !raw.is_empty() && !raw.contains('\\') && raw.is_ascii() && !raw.contains('"') {
            ensure!(!raw.split(',').any(str::is_empty), "empty ALPN identifier");
            return Ok(None);
        }
        let ids = protocols(value)?;
        // Use the existing parser to resolve names, validate all other
        // parameters, reject duplicates and sort the keys. Replace just the
        // ALPN value in the resulting uncompressed RDATA.
        let offset = input.len() - fields.len() - token.len();
        let mut data = equivalent(
            parser,
            kind,
            &format!("{}alpn=h2{fields}", &input[..offset]),
        )?;
        let mut src = Parser::from_ref(data.as_slice());
        src.advance(2)?;
        domain::base::Name::parse(&mut src)?;
        while src.remaining() > 0 {
            let code = src.parse_u16_be()?;
            let size = usize::from(src.parse_u16_be()?);
            let start = src.pos();
            src.advance(size)?;
            if code == 1 {
                ensure!(
                    data.len() - size + ids.len() <= usize::from(u16::MAX),
                    "record data too long"
                );
                data[start - 2..start].copy_from_slice(&(ids.len() as u16).to_be_bytes());
                data.splice(start..start + size, ids);
                return Ok(Some(data));
            }
        }
        bail!("missing ALPN value");
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn protocol_list_boundaries() {
        assert_eq!(protocols(r"foo\\,bar,h2").unwrap(), b"\x07foo,bar\x02h2");
        assert_eq!(protocols(r"a\092\092b").unwrap(), b"\x03a\\b");
        assert_eq!(protocols(r"h2\044h3").unwrap(), b"\x02h2\x02h3");
        assert_eq!(protocols(&r"\097".repeat(255)).unwrap()[0], 255);
        assert!(protocols(&r"\097".repeat(256)).is_err());
        assert!(protocols(&"a,".repeat(32768)).is_err());
        for invalid in [r#"a"b"#, r#""a"b""#, r"foo\\x", r"foo\\", "a,,b"] {
            assert!(protocols(invalid).is_err());
        }
    }
}

//! Go permits records with omitted data at some token boundaries.
//! Keep these distinct from explicitly supplied RFC 3597 data.
use super::source::{is_class, is_ttl, next_field};
use anyhow::{Result, ensure};
use domain::base::iana::Rtype;
use std::io::BufRead;

pub(super) fn type_code(field: &str) -> Option<u16> {
    if field.eq_ignore_ascii_case("NSAP-PTR") {
        return Some(23);
    }
    if field
        .get(..4)
        .is_some_and(|s| s.eq_ignore_ascii_case("TYPE"))
    {
        let suffix = &field[4..];
        return suffix
            .bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| suffix.parse().ok())?;
    }
    let code = field.parse::<Rtype>().ok()?.to_int();
    crate::wire::type_mnemonic(code)
        .filter(|name| field.eq_ignore_ascii_case(name))
        .map(|_| code)
}

// A pending newline after a mnemonic requires EOF on the next token.
// CR and balanced parentheses alone do not produce tokens.
fn end_of_tokens(reader: &mut impl BufRead) -> std::io::Result<bool> {
    let mut depth = 0usize;
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Ok(depth == 0);
        }
        for &b in buf {
            match b {
                b'\r' => (),
                b'(' => depth += 1,
                b')' if depth > 0 => depth -= 1,
                b'\n' if depth > 0 => (),
                _ => return Ok(false),
            }
        }
        let len = buf.len();
        reader.consume(len);
    }
}

pub(super) fn record<'a>(
    line: &'a str,
    terminated: bool,
    commented: bool,
    reader: &mut impl BufRead,
) -> Result<Option<(&'a str, u16)>> {
    if line.starts_with('$') {
        return Ok(None);
    }
    let mut rest = line;
    if !line.starts_with([' ', '\t']) {
        next_field(&mut rest);
    }
    while let Some(field) = next_field(&mut rest) {
        if !rest.is_empty() && field.eq_ignore_ascii_case("ANY") {
            // At a space the lexer sees a class and also disables later
            // type recognition. At LF the same token is a type instead.
            ensure!(rest.trim().is_empty(), "unexpected data after ANY");
            return Ok(None);
        }
        if is_ttl(field) || is_class(field) && !field.eq_ignore_ascii_case("ANY") {
            continue;
        }
        if !rest.trim_matches([' ', '\t']).is_empty() {
            return Ok(None);
        }
        let Some(code) = type_code(field) else {
            return Ok(None);
        };
        if rest.is_empty() {
            // With no space, only LF can terminate a mnemonic as a type.
            // The following token must then be EOF.
            ensure!(
                terminated
                    && !commented
                    && !field
                        .get(..4)
                        .is_some_and(|s| s.eq_ignore_ascii_case("TYPE"))
                    && end_of_tokens(reader)?,
                "missing data after record type"
            );
        } else if terminated || commented {
            // Only these text and blob scanners accept a blank data field
            // followed by an explicit end-of-line token.
            ensure!(
                matches!(
                    code,
                    13 | 16 | 19 | 20 | 31 | 32 | 42 | 49 | 56 | 61 | 99 | 100 | 258 | 261
                ),
                "missing record data"
            );
        }
        let prefix = &line[..line.len() - rest.len() - field.len()];
        return Ok(Some((prefix, code)));
    }
    Ok(None)
}

// Packed lengths of the fixed fields of a zero-valued Go record.
// Variable-length strings, names, addresses and blobs contribute no data.
pub(super) fn data(code: u16) -> Vec<u8> {
    let len = match code {
        24 => 18,  // SIG
        249 => 16, // TKEY
        _ => crate::wire::extra::empty_len(code).unwrap_or(0),
    };
    vec![0; len]
}

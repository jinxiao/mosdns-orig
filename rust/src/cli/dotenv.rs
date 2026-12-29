//! Viper dotenv configuration files. Never evaluate shell commands or
//! install the parsed variables into the process environment.
use super::settings::MAX_DEPTH;
use anyhow::{Context, Result, ensure};
use regex::bytes::Regex;
use serde_yaml_ng::{Mapping, Value};
use std::collections::btree_map::Entry;
use std::io::Write as _;
use std::{borrow::Cow, collections::BTreeMap, fmt::Write, sync::LazyLock};

const MAX_BYTES: usize = 16 << 20;
// Go's scanner limits each decoded physical line, before trimming.
const MAX_LINE: usize = 65535;
// gotenv accepts embedded quotes up to the last closing delimiter that
// leaves only whitespace or a comment. Unquoted values stop at '#'.
static ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?-u)\A(?:export[ \t\f\n]+)?([a-zA-Z0-9_.]+)(?:[ \t\f\n]*=[ \t\f\n]*|:[ \t\f\n]+?)('(?s:.*)'|"(?s:.*)"|[^#\n]*)[ \t\f\n]*(?:#.*)?\z"#).unwrap()
});
static UNESCAPE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?-u)\\([^$])").unwrap());

type Fields = BTreeMap<String, Vec<u8>>;

fn append(out: &mut Vec<u8>, s: &[u8], budget: &mut usize) -> Result<()> {
    *budget = budget
        .checked_sub(s.len())
        .context("dotenv expansion too large")?;
    out.extend_from_slice(s);
    Ok(())
}

fn expand(value: &[u8], previous: &Fields, budget: &mut usize) -> Result<Vec<u8>> {
    let mut result = Vec::new();
    let mut tail = value;
    while let Some(dollar) = tail.iter().position(|&b| b == b'$') {
        let before = &tail[..dollar];
        tail = &tail[dollar + 1..];
        if let Some(prefix) = before.strip_suffix(b"\\") {
            append(&mut result, prefix, budget)?;
            append(&mut result, b"$", budget)?;
            continue;
        }
        append(&mut result, before, budget)?;
        let name = tail.strip_prefix(b"{").unwrap_or(tail);
        let len = name
            .iter()
            .copied()
            .take_while(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
            .count();
        if len == 0 {
            append(&mut result, b"$", budget)?;
            continue;
        }
        let (key, rest) = name.split_at(len);
        let key = std::str::from_utf8(key)?;
        tail = rest.strip_prefix(b"}").unwrap_or(rest);
        if let Some(env) = std::env::var_os(key) {
            append(&mut result, env.as_encoded_bytes(), budget)?;
        } else if let Some(local) = previous.get(key) {
            append(&mut result, local, budget)?;
        }
    }
    append(&mut result, tail, budget)?;
    Ok(result)
}

// The second result records whether the decoder has pending input at EOF.
// transform.Reader returns those final decoded bytes and EOF together.
fn text(bytes: &[u8]) -> (Cow<'_, [u8]>, bool) {
    match bytes {
        [0xff, 0xfe, rest @ ..] | [0xfe, 0xff, rest @ ..] => {
            let (pairs, extra) = rest.as_chunks::<2>();
            let decode = if bytes[0] == 0xff {
                u16::from_le_bytes
            } else {
                u16::from_be_bytes
            };
            let mut units = pairs.iter().copied().map(decode).peekable();
            let mut result = String::with_capacity(pairs.len());
            let mut pending = !extra.is_empty();
            while let Some(unit) = units.next() {
                let surrogate = (0xd800..=0xdfff).contains(&unit);
                pending |= surrogate && units.peek().is_none();
                // x/text consumes a following low surrogate even after
                // another low surrogate, producing one replacement in
                // that case. An unpaired high leaves its successor intact.
                let code = if surrogate
                    && let Some(low) = units.next_if(|v| (0xdc00..=0xdfff).contains(v))
                    && unit <= 0xdbff
                {
                    0x10000 + ((u32::from(unit) - 0xd800) << 10) + u32::from(low - 0xdc00)
                } else {
                    u32::from(unit)
                };
                result.push(char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER));
            }
            if !extra.is_empty() {
                result.push(char::REPLACEMENT_CHARACTER);
            }
            (Cow::Owned(result.into_bytes()), pending)
        }
        // A BOM selects the x/text decoder, which replaces each maximal
        // invalid subsequence before gotenv measures the physical line.
        [0xef, 0xbb, 0xbf, rest @ ..] => {
            // x/text waits for the entire sequence before checking its
            // continuation bytes. Even a malformed tail can be pending.
            let pending = rest.iter().rev().take(3).enumerate().any(|(i, b)| match b {
                0xc2..=0xdf => i == 0,
                0xe0..=0xef => i < 2,
                0xf0..=0xf4 => true,
                _ => false,
            });
            let decoded = match String::from_utf8_lossy(rest) {
                Cow::Borrowed(s) => Cow::Borrowed(s.as_bytes()),
                Cow::Owned(s) => Cow::Owned(s.into_bytes()),
            };
            (decoded, pending)
        }
        _ => (Cow::Borrowed(bytes), false),
    }
}

fn read_fields(path: &str) -> Result<Fields> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    parse(&bytes)
}

// Only whitespace along the two edges can be trimmed. An invalid byte
// is never whitespace, and must not change the decoded line length.
fn trim(raw: &[u8]) -> &[u8] {
    if let Ok(s) = std::str::from_utf8(raw) {
        return s.trim().as_bytes();
    }
    let mut chunks = raw.utf8_chunks();
    let first = chunks.next().unwrap().valid();
    let start = first.len() - first.trim_start().len();
    let last = chunks
        .last()
        .filter(|s| s.invalid().is_empty())
        .map_or("", |s| s.valid());
    &raw[start..raw.len() - (last.len() - last.trim_end().len())]
}

// gotenv detects a multiline assignment before parsing the actual key.
// It looks for '=' anywhere on the first line, falling back to ':'.
fn open_quote(line: &[u8]) -> Option<u8> {
    let delimiter = line
        .iter()
        .position(|&b| b == b'=')
        .or_else(|| line.iter().position(|&b| b == b':'))?;
    let value = trim(&line[delimiter + 1..]);
    let &quote = value.first()?;
    if !matches!(quote, b'\'' | b'"') {
        return None;
    }
    let body = trim(&value[1..]);
    if let Some(i) = body.iter().rposition(|&b| b == quote)
        && value[i] != b'\\'
    {
        return None;
    }
    Some(quote)
}

fn physical_lines(mut source: &[u8], pending: bool) -> impl Iterator<Item = Result<&[u8]>> {
    std::iter::from_fn(move || {
        if source.is_empty() {
            return None;
        }
        let end = source
            .iter()
            .position(|b| matches!(b, b'\r' | b'\n'))
            .unwrap_or(source.len());
        let (line, rest) = source.split_at(end);
        source = match rest {
            [] => b"",
            [b'\r', b'\n', ..] => &rest[2..],
            _ => &rest[1..],
        };
        // A full scanner buffer still yields a final unterminated
        // token if the read that filled it also signaled EOF.
        let limit = MAX_LINE + usize::from(rest.is_empty() && pending);
        Some(
            (line.len() <= limit)
                .then_some(line)
                .context("dotenv line too long"),
        )
    })
}

fn parse(bytes: &[u8]) -> Result<Fields> {
    ensure!(bytes.len() <= MAX_BYTES, "dotenv file too large");
    let (source, pending) = text(bytes);
    let mut lines = physical_lines(&source, pending).enumerate();
    let mut env = BTreeMap::new();
    let mut budget = MAX_BYTES;
    let mut paths = 0;
    while let Some((idx, line)) = lines.next() {
        let line = trim(line?);
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        let mut line = Cow::Borrowed(line);
        if let Some(quote) = open_quote(&line) {
            loop {
                let part = lines.next().context("unclosed dotenv quote")?.1?;
                line.to_mut().push(b'\n');
                line.to_mut().extend_from_slice(part);
                if let Some(i) = part.iter().rposition(|&b| b == quote)
                    && !part[..i].ends_with(b"\\")
                {
                    break;
                }
            }
        }
        let fields = ASSIGN
            .captures(&line)
            .with_context(|| format!("invalid dotenv line {}", idx + 1))?;
        let key = std::str::from_utf8(&fields[1])?;
        paths += key.split('.').count();
        ensure!(paths <= 100_000, "too many dotenv keys");
        let raw = trim(&fields[2]);
        let value = match raw {
            [b'\'', inner @ .., b'\''] => {
                budget = budget
                    .checked_sub(inner.len())
                    .context("dotenv expansion too large")?;
                inner.to_vec()
            }
            [b'"', inner @ .., b'"'] if inner.contains(&b'\\') => {
                static NEWLINE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\\n").unwrap());
                static RETURN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\\r").unwrap());
                let text = NEWLINE.replace_all(inner, &b"\n"[..]);
                let text = RETURN.replace_all(&text, &b"\r"[..]);
                expand(&UNESCAPE.replace_all(&text, &b"$1"[..]), &env, &mut budget)?
            }
            [b'"', inner @ .., b'"'] => expand(inner, &env, &mut budget)?,
            _ => expand(raw, &env, &mut budget)?,
        };
        env.insert(key.to_owned(), value);
    }
    Ok(env)
}

// Keep names case-sensitive while expanding variables, then compare the
// resulting bytes before lossy output encodings can hide a conflict.
fn normalized(env: Fields) -> Result<Fields> {
    let mut fields = Fields::new();
    for (mut key, value) in env {
        key.make_ascii_lowercase();
        ensure!(
            key.split('.').count() <= MAX_DEPTH,
            "invalid dotenv key path"
        );
        match fields.entry(key) {
            Entry::Vacant(e) => {
                e.insert(value);
            }
            Entry::Occupied(e) => {
                ensure!(e.get() == &value, "conflicting dotenv paths");
            }
        }
    }
    Ok(fields)
}

fn settings(env: Fields, target: &str) -> Result<Value> {
    // Leave dotted names intact for the shared settings pass. In particular
    // a leading dot must be expanded after empty root selection.
    let mut root = Mapping::new();
    for (key, value) in normalized(env)? {
        root.insert(key.into(), scalar(value, target)?);
    }
    Ok(Value::Mapping(root))
}

// Go's JSON encoder and Unicode key normalization replace each
// invalid byte separately, including truncated multi-byte sequences.
pub(super) fn replace_invalid(bytes: &[u8]) -> String {
    let mut text = String::new();
    for chunk in bytes.utf8_chunks() {
        text.push_str(chunk.valid());
        text.extend(std::iter::repeat_n(
            char::REPLACEMENT_CHARACTER,
            chunk.invalid().len(),
        ));
    }
    text
}

// A BOM-less dotenv value is a Go byte string. Let the destination
// format decide how to represent invalid bytes, after interpolation.
fn scalar(raw: Vec<u8>, target: &str) -> Result<Value> {
    let err = match String::from_utf8(raw) {
        Ok(text) => return Ok(Value::String(text)),
        Err(err) => err,
    };
    match target {
        "yaml" | "yml" | "toml" => {
            use base64::{Engine, engine::general_purpose::STANDARD};
            use serde_yaml_ng::value::{Tag, TaggedValue};
            Ok(Value::Tagged(Box::new(TaggedValue {
                tag: Tag::new("binary"),
                value: Value::String(STANDARD.encode(err.as_bytes())),
            })))
        }
        "json" => Ok(replace_invalid(err.as_bytes()).into()),
        _ => anyhow::bail!("invalid UTF-8 in dotenv value"),
    }
}

pub(super) fn read(path: &str, target: &str) -> Result<Value> {
    settings(read_fields(path)?, target)
}

// serde_yaml_ng only emits local tags (!binary). Write the standard
// !!binary tag at the relevant leaves, never by replacing user text.
pub(super) fn yaml(value: &Value) -> Result<String> {
    fn contains_binary(v: &Value) -> bool {
        match v {
            Value::Tagged(_) => true,
            Value::Mapping(map) => map.values().any(contains_binary),
            _ => false,
        }
    }
    fn emit(out: &mut String, map: &Mapping, indent: &str) -> Result<()> {
        for (key, value) in map {
            let key = serde_yaml_ng::to_string(key)?;
            let key = key.trim_end();
            if key.len() > 1024 {
                writeln!(out, "{indent}? {key}")?;
                write!(out, "{indent}:")?;
            } else {
                write!(out, "{indent}{key}:")?;
            }
            match value {
                Value::Mapping(child) => {
                    out.push('\n');
                    emit(out, child, &format!("{indent}  "))?;
                }
                // Keep text on one line. Indenting every embedded
                // newline can multiply an expanded value by the depth.
                Value::String(text) => {
                    out.push_str(" \"");
                    for c in text.chars() {
                        match c {
                            '"' | '\\' => {
                                out.push('\\');
                                out.push(c);
                            }
                            '\n' => out.push_str("\\n"),
                            '\r' => out.push_str("\\r"),
                            '\t' => out.push_str("\\t"),
                            '\u{2028}' | '\u{2029}' | '\u{feff}' | '\u{fffe}' | '\u{ffff}' => {
                                write!(out, "\\u{:04X}", c as u32)?;
                            }
                            c if c.is_control() => write!(out, "\\u{:04X}", c as u32)?,
                            c => out.push(c),
                        }
                    }
                    out.push_str("\"\n");
                }
                Value::Tagged(binary) => {
                    let data = binary.value.as_str().context("invalid binary value")?;
                    writeln!(out, " !!binary {data}")?;
                }
                _ => anyhow::bail!("invalid dotenv value"),
            }
        }
        Ok(())
    }
    if !contains_binary(value) {
        return Ok(serde_yaml_ng::to_string(value)?);
    }
    let mut out = String::new();
    emit(&mut out, value.as_mapping().context("expected a map")?, "")?;
    Ok(out)
}

// Rewriting a dotenv file keeps the expanded bytes. Validate the same
// path hierarchy and flattened key collisions as for text-only inputs.
pub(super) fn transcode(path: &str) -> Result<Vec<u8>> {
    let fields = normalized(read_fields(path)?)?;
    // This byte-preserving path skips settings::prepare. Check that no
    // scalar would also have to be a parent before flattening its name.
    for key in fields.keys() {
        for (dot, _) in key.match_indices('.') {
            ensure!(
                !fields.contains_key(&key[..dot]),
                "conflicting dotenv paths"
            );
        }
    }
    let mut flattened = BTreeMap::new();
    for (key, bytes) in fields {
        let name = key.trim_start_matches('.').replace('.', "_");
        match flattened.entry(name) {
            Entry::Vacant(e) => {
                e.insert(bytes);
            }
            Entry::Occupied(e) => ensure!(e.get() == &bytes, "duplicate flattened dotenv key"),
        }
    }
    let mut result = Vec::new();
    for (name, bytes) in flattened {
        result.extend_from_slice(name.to_ascii_uppercase().as_bytes());
        result.push(b'=');
        result.extend_from_slice(&bytes);
        result.push(b'\n');
    }
    Ok(result)
}

fn sorted(map: &Mapping) -> Result<BTreeMap<String, &Value>> {
    let mut result = BTreeMap::new();
    for (key, value) in map {
        let key = key.as_str().context("expected a string key")?;
        let name = crate::case::lower(key).into_owned();
        ensure!(
            result.insert(name, value).is_none(),
            "conflicting dotenv keys"
        );
    }
    Ok(result)
}

// Go's default %v for float64 uses shortest, round-to-even digits and
// switches to scientific notation outside decimal exponents -4..=5.
// Reuse Ryū's digits rather than rounding the mantissa a second time.
fn float(out: &mut String, value: f64) {
    if value.is_nan() {
        out.push_str("NaN");
        return;
    }
    if value.is_sign_negative() {
        out.push('-');
    }
    if value.is_infinite() {
        out.push_str(if value.is_sign_negative() {
            "Inf"
        } else {
            "+Inf"
        });
        return;
    }
    let mut buffer = ryu::Buffer::new();
    let text = buffer.format_finite(value.abs());
    let text = text.strip_suffix(".0").unwrap_or(text);
    if let Some((digits, exp)) = text.split_once('e') {
        out.push_str(digits);
        out.push('e');
        let sign = if exp.starts_with('-') { '-' } else { '+' };
        out.push(sign);
        let exp = exp.trim_start_matches(['-', '+']);
        if exp.len() == 1 {
            out.push('0');
        }
        out.push_str(exp);
    } else if let Some(digits) = text.strip_prefix("0.0000") {
        // Ryū uses fixed-point notation down to 1e-5.
        out.push_str(&digits[..1]);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push_str("e-05");
    } else if value.abs() >= 1e6 {
        let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
        let rest = whole[1..].trim_end_matches('0');
        out.push_str(&whole[..1]);
        if !fraction.is_empty() {
            out.push('.');
            out.push_str(&whole[1..]);
            out.push_str(fraction);
        } else if !rest.is_empty() {
            out.push('.');
            out.push_str(rest);
        }
        write!(out, "e+{:02}", whole.len() - 1).unwrap();
    } else {
        out.push_str(text);
    }
}

// Viper formats sequences as a single Go-style string. This format is
// lossy and should not be used for round trips with structured data.
fn display(
    out: &mut Vec<u8>,
    value: &Value,
    depth: usize,
    json: bool,
    scratch: &mut String,
) -> Result<()> {
    ensure!(depth <= MAX_DEPTH, "dotenv nesting too deep");
    match value {
        Value::Null => out.extend_from_slice(b"<nil>"),
        Value::Bool(b) => write!(out, "{b}")?,
        // Go decodes all JSON numbers into float64 for config conversion.
        Value::Number(n) if json || n.is_f64() => {
            scratch.clear();
            float(scratch, n.as_f64().unwrap());
            out.extend_from_slice(scratch.as_bytes());
        }
        Value::Number(n) => write!(out, "{n}")?,
        Value::String(s) => out.extend_from_slice(s.as_bytes()),
        Value::Sequence(seq) => {
            out.push(b'[');
            for (i, part) in seq.iter().enumerate() {
                if i > 0 {
                    out.push(b' ')
                }
                display(out, part, depth + 1, json, scratch)?;
            }
            out.push(b']');
        }
        Value::Mapping(map) => {
            out.extend_from_slice(b"map[");
            for (i, (name, part)) in sorted(map)?.into_iter().enumerate() {
                if i > 0 {
                    out.push(b' ')
                }
                write!(out, "{name}:")?;
                display(out, part, depth + 1, json, scratch)?;
            }
            out.push(b']');
        }
        Value::Tagged(tagged) if tagged.tag == "binary" => {
            use base64::{Engine, engine::general_purpose::STANDARD};
            let encoded = tagged.value.as_str().context("invalid binary data")?;
            STANDARD.decode_vec(encoded, out)?;
        }
        Value::Tagged(_) => anyhow::bail!("unsupported YAML tag in dotenv output"),
    }
    Ok(())
}

pub(super) fn encode(value: &Value, json: bool) -> Result<Vec<u8>> {
    fn flatten<'a>(
        dest: &mut BTreeMap<String, &'a Value>,
        prefix: &str,
        map: &'a Mapping,
        json: bool,
        depth: usize,
        budget: &mut usize,
    ) -> Result<()> {
        ensure!(depth <= MAX_DEPTH, "dotenv nesting too deep");
        for (key, value) in sorted(map)? {
            *budget = budget
                .checked_sub(prefix.len() + key.len())
                .context("dotenv keys too large")?;
            let key = format!("{prefix}{key}");
            if let Some(child) = value.as_mapping() {
                // Viper inserts a separator only after a nonempty prefix.
                let next = if key.is_empty() {
                    key
                } else {
                    format!("{key}_")
                };
                flatten(dest, &next, child, json, depth + 1, budget)?;
            } else if !value.is_null()
                && let Some(previous) = dest.insert(key, value)
            {
                // Go map iteration can choose either value. Accept the
                // collision only when both choices write identical bytes.
                let (mut left, mut right, mut scratch) = (Vec::new(), Vec::new(), String::new());
                display(&mut left, previous, 0, json, &mut scratch)?;
                display(&mut right, value, 0, json, &mut scratch)?;
                ensure!(left == right, "duplicate flattened dotenv key");
            }
        }
        Ok(())
    }
    let mut fields = BTreeMap::new();
    let mut budget = MAX_BYTES;
    flatten(
        &mut fields,
        "",
        value.as_mapping().context("expected a map")?,
        json,
        0,
        &mut budget,
    )?;
    let mut out = Vec::new();
    // Viper sorts the flattened names before uppercasing. Different
    // names such as i and dotless ı still produce separate output lines.
    let mut scratch = String::new();
    for (name, val) in fields {
        write!(out, "{}=", crate::case::upper(&name))?;
        display(&mut out, val, 0, json, &mut scratch)?;
        out.push(b'\n');
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::settings::{Target, prepare};
    #[test]
    fn go_float_exponents_and_rounding() {
        let mut text = String::new();
        for (value, formatted) in [
            (-0.0, "-0"),
            (0.0, "0"),
            (1e-4, "0.0001"),
            (1e-5, "1e-05"),
            (-1.23e-5, "-1.23e-05"),
            (1e-6, "1e-06"),
            (1e6_f64.next_down(), "999999.9999999999"),
            (1e6, "1e+06"),
            (1e6_f64.next_up(), "1.0000000000000001e+06"),
            (-1.21e15, "-1.21e+15"),
            (f64::from_bits(1), "5e-324"),
            (f64::MAX, "1.7976931348623157e+308"),
            (f64::NAN, "NaN"),
            (f64::INFINITY, "+Inf"),
            (f64::NEG_INFINITY, "-Inf"),
        ] {
            text.clear();
            float(&mut text, value);
            assert_eq!(text, formatted);
        }
    }

    #[test]
    fn mixed_binary_yaml_bounds_multiline_output() {
        let mut raw = b"B=\xff\n".to_vec();
        raw.extend_from_slice("a.".repeat(63).as_bytes());
        raw.extend_from_slice(b"m=\"");
        raw.extend_from_slice("\\n".repeat(16_384).as_bytes());
        raw.push(b'"');
        let mut value = settings(parse(&raw).unwrap(), "yaml").unwrap();
        prepare(&mut value, Target::Yaml, false).unwrap();
        let output = yaml(&value).unwrap();
        assert!(output.contains("b: !!binary /w=="));
        assert!(output.len() < 50_000);
        assert!(output.contains(&format!("m: \"{}\"", "\\n".repeat(16_384))));
    }

    #[test]
    fn bound_expansion_and_keys() {
        let decode = |bytes: &[u8]| -> Result<Value> {
            let mut value = settings(parse(bytes)?, "")?;
            prepare(&mut value, Target::Load, false)?;
            Ok(value)
        };
        let mut budget = 2;
        assert!(append(&mut Vec::new(), b"abc", &mut budget).is_err());
        assert!(decode(format!("{}b=value", "a.".repeat(MAX_DEPTH)).as_bytes()).is_err());
        assert!(decode(b"a=one\na.b=two").is_err());
        assert!(decode(b"a..b=value").is_err());
        assert!(decode(b"API.http=127.0.0.1:53\napi=x").is_err());
        assert!(decode(b"api.status=true\nAPI.STATUS=false").is_err());
        let collision: Value = serde_yaml_ng::from_str("A: x\na: y").unwrap();
        assert!(encode(&collision, false).is_err());
        let repeated: Value = serde_yaml_ng::from_str("i: x\nı: y").unwrap();
        assert_eq!(encode(&repeated, false).unwrap(), b"I=x\nI=y\n");
        assert_eq!(decode(b"A=one\nA=two").unwrap()["a"], "two");
        assert!(decode(&[0xfe, 0xff, 0x41]).is_err());
        assert!(
            !decode(b"bad-key=hidden")
                .unwrap_err()
                .to_string()
                .contains("hidden")
        );
        let collision: Value = serde_yaml_ng::from_str("a: {b: 1}\na_b: 2").unwrap();
        assert!(encode(&collision, false).is_err());
    }
}

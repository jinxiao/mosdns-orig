//! Viper dotenv configuration files. Never evaluate shell commands or
//! install the parsed variables into the process environment.
use anyhow::{Context, Result, ensure};
use regex::Regex;
use serde_yaml_ng::{Mapping, Value};
use std::{borrow::Cow, collections::BTreeMap, fmt::Write, sync::LazyLock};

const MAX_BYTES: usize = 16 << 20;
const MAX_DEPTH: usize = 64;
// Go's scanner limits each decoded physical line, before trimming.
const MAX_LINE: usize = 65535;
// gotenv accepts embedded quotes up to the last closing delimiter that
// leaves only whitespace or a comment. Unquoted values stop at '#'.
static ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\A(?:export[ \t\f\n]+)?([a-zA-Z0-9_.]+)(?:[ \t\f\n]*=[ \t\f\n]*|:[ \t\f\n]+?)('(?s:.*)'|"(?s:.*)"|[^#\n]*)[ \t\f\n]*(?:#.*)?\z"#).unwrap()
});
static UNESCAPE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\\([^$])").unwrap());

fn append(out: &mut String, s: &str, budget: &mut usize) -> Result<()> {
    *budget = budget
        .checked_sub(s.len())
        .context("dotenv expansion too large")?;
    out.push_str(s);
    Ok(())
}

fn expand(value: &str, previous: &BTreeMap<String, String>, budget: &mut usize) -> Result<String> {
    let mut result = String::new();
    let mut tail = value;
    while let Some(dollar) = tail.find('$') {
        let before = &tail[..dollar];
        tail = &tail[dollar + 1..];
        // A backslash quotes the dollar sign even without a variable
        // name. Single-quoted values never reach this function.
        if let Some(prefix) = before.strip_suffix('\\') {
            append(&mut result, prefix, budget)?;
            append(&mut result, "$", budget)?;
            continue;
        }
        append(&mut result, before, budget)?;
        let name = tail.strip_prefix('{').unwrap_or(tail);
        let len = name
            .bytes()
            .take_while(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
            .count();
        if len == 0 {
            append(&mut result, "$", budget)?;
            continue;
        }
        let (key, rest) = name.split_at(len);
        tail = rest.strip_prefix('}').unwrap_or(rest);
        if let Ok(env) = std::env::var(key) {
            append(&mut result, &env, budget)?;
        } else if let Some(local) = previous.get(key) {
            append(&mut result, local, budget)?;
        }
    }
    append(&mut result, tail, budget)?;
    Ok(result)
}

// The second result records whether the decoder has pending input at EOF.
// transform.Reader returns those final decoded bytes and EOF together.
fn text(bytes: &[u8]) -> Result<(Cow<'_, str>, bool)> {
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
            Ok((Cow::Owned(result), pending))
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
            Ok((String::from_utf8_lossy(rest), pending))
        }
        _ => Ok((Cow::Borrowed(std::str::from_utf8(bytes)?), false)),
    }
}

pub(super) fn read(path: &str) -> Result<Value> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    decode(&bytes)
}

// gotenv detects a multiline assignment before parsing the actual key.
// It looks for '=' anywhere on the first line, falling back to ':'.
fn open_quote(line: &str) -> Option<char> {
    let delimiter = line.find('=').or_else(|| line.find(':'))?;
    let value = line[delimiter + 1..].trim();
    let quote = value.chars().next()?;
    if !matches!(quote, '\'' | '"') {
        return None;
    }
    let body = value[1..].trim();
    if let Some(i) = body.rfind(quote)
        && value.as_bytes()[i] != b'\\'
    {
        return None;
    }
    Some(quote)
}

fn physical_lines(mut source: &str, pending: bool) -> impl Iterator<Item = Result<&str>> {
    std::iter::from_fn(move || {
        if source.is_empty() {
            return None;
        }
        let end = source.find(['\r', '\n']).unwrap_or(source.len());
        let (line, rest) = source.split_at(end);
        source = match rest.as_bytes() {
            [] => "",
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

fn decode(bytes: &[u8]) -> Result<Value> {
    ensure!(bytes.len() <= MAX_BYTES, "dotenv file too large");
    let (source, pending) = text(bytes)?;
    let mut lines = physical_lines(&source, pending).enumerate();
    let mut env = BTreeMap::new();
    let mut budget = MAX_BYTES;
    let mut paths = 0;
    while let Some((idx, line)) = lines.next() {
        let line = line?.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut line = Cow::Borrowed(line);
        if let Some(quote) = open_quote(&line) {
            loop {
                let part = lines.next().context("unclosed dotenv quote")?.1?;
                line.to_mut().push('\n');
                line.to_mut().push_str(part);
                if let Some(i) = part.rfind(quote)
                    && !part[..i].ends_with('\\')
                {
                    break;
                }
            }
        }
        let fields = ASSIGN
            .captures(&line)
            .with_context(|| format!("invalid dotenv line {}", idx + 1))?;
        let key = &fields[1];
        paths += key.split('.').count();
        ensure!(paths <= 100_000, "too many dotenv keys");
        let raw = fields[2].trim();
        let value = if let Some(inner) = raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
            budget = budget
                .checked_sub(inner.len())
                .context("dotenv expansion too large")?;
            inner.to_owned()
        } else if let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
            if inner.contains('\\') {
                let unquoted = inner.replace(r"\n", "\n").replace(r"\r", "\r");
                expand(&UNESCAPE.replace_all(&unquoted, "$1"), &env, &mut budget)?
            } else {
                expand(inner, &env, &mut budget)?
            }
        } else {
            expand(raw, &env, &mut budget)?
        };
        env.insert(key.to_owned(), value);
    }
    let mut root = Mapping::new();
    for (key, val) in env {
        let mut node = &mut root;
        let lower = key.to_ascii_lowercase();
        let mut path = lower.split('.').peekable();
        let mut depth = 0;
        while let Some(field) = path.next() {
            depth += 1;
            ensure!(
                depth <= MAX_DEPTH && !field.is_empty(),
                "invalid dotenv key path"
            );
            if path.peek().is_none() {
                ensure!(
                    node.insert(Value::String(field.into()), Value::String(val))
                        .is_none(),
                    "conflicting dotenv paths"
                );
                break;
            }
            node = node
                .entry(Value::String(field.into()))
                .or_insert_with(|| Value::Mapping(Mapping::new()))
                .as_mapping_mut()
                .context("conflicting dotenv paths")?;
        }
    }
    Ok(Value::Mapping(root))
}

fn sorted(map: &Mapping) -> Result<BTreeMap<String, &Value>> {
    let mut result = BTreeMap::new();
    for (key, value) in map {
        let name = key
            .as_str()
            .context("expected a string key")?
            .to_lowercase();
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
fn display(out: &mut String, value: &Value, depth: usize, json: bool) -> Result<()> {
    ensure!(depth <= MAX_DEPTH, "dotenv nesting too deep");
    match value {
        Value::Null => out.push_str("<nil>"),
        Value::Bool(b) => write!(out, "{b}")?,
        // Go decodes all JSON numbers into float64 for config conversion.
        Value::Number(n) if json || n.is_f64() => float(out, n.as_f64().unwrap()),
        Value::Number(n) => write!(out, "{n}")?,
        Value::String(s) => out.push_str(s),
        Value::Sequence(seq) => {
            out.push('[');
            for (i, part) in seq.iter().enumerate() {
                if i > 0 {
                    out.push(' ')
                }
                display(out, part, depth + 1, json)?;
            }
            out.push(']');
        }
        Value::Mapping(map) => {
            out.push_str("map[");
            for (i, (name, part)) in sorted(map)?.into_iter().enumerate() {
                if i > 0 {
                    out.push(' ')
                }
                write!(out, "{name}:")?;
                display(out, part, depth + 1, json)?;
            }
            out.push(']');
        }
        Value::Tagged(_) => anyhow::bail!("unsupported YAML tag in dotenv output"),
    }
    Ok(())
}

pub(super) fn encode(value: &Value, json: bool) -> Result<String> {
    fn flatten<'a>(
        dest: &mut BTreeMap<String, &'a Value>,
        prefix: &str,
        map: &'a Mapping,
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
                flatten(dest, &format!("{key}_"), child, depth + 1, budget)?;
            } else if !value.is_null() {
                ensure!(
                    dest.insert(key, value).is_none(),
                    "duplicate flattened dotenv key"
                );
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
        0,
        &mut budget,
    )?;
    let mut out = String::new();
    // Unicode uppercasing can merge distinct lowercase keys, e.g. ß and ss.
    let mut emitted = std::collections::HashSet::with_capacity(fields.len());
    for (name, val) in fields {
        let uppercase = name.to_uppercase();
        write!(out, "{uppercase}=")?;
        ensure!(
            emitted.insert(uppercase),
            "conflicting uppercase dotenv keys"
        );
        display(&mut out, val, 0, json)?;
        out.push('\n');
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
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
    fn bound_expansion_and_keys() {
        let mut budget = 2;
        assert!(append(&mut String::new(), "abc", &mut budget).is_err());
        assert!(decode(format!("{}b=value", "a.".repeat(MAX_DEPTH)).as_bytes()).is_err());
        assert!(decode(b"a=one\na.b=two").is_err());
        assert!(decode(b"a..b=value").is_err());
        assert!(decode(b"API.http=127.0.0.1:53\napi=x").is_err());
        assert!(decode(b"api.status=true\nAPI.STATUS=false").is_err());
        let collision: Value = serde_yaml_ng::from_str("A: x\na: y").unwrap();
        assert!(encode(&collision, false).is_err());
        let collision: Value = serde_yaml_ng::from_str("ss: x\nß: y").unwrap();
        assert!(encode(&collision, false).is_err());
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

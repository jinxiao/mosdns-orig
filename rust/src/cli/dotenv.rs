//! Viper dotenv configuration files. Never evaluate shell commands or
//! install the parsed variables into the process environment.
use anyhow::{Context, Result, ensure};
use regex::Regex;
use serde_yaml_ng::{Mapping, Value};
use std::{borrow::Cow, collections::BTreeMap, fmt::Write, sync::LazyLock};

const MAX_BYTES: usize = 16 << 20;
const MAX_DEPTH: usize = 64;
static ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:export[ \t]+)?([a-zA-Z0-9_.]+)(?:[ \t]*=[ \t]*|:[ \t]+)(.*)$").unwrap()
});
static VARIABLE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(\\)?\$\{?([A-Z0-9_]+)\}?").unwrap());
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
    let mut start = 0;
    for capture in VARIABLE.captures_iter(value) {
        let full = capture.get(0).unwrap();
        append(&mut result, &value[start..full.start()], budget)?;
        let key = &capture[2];
        if capture.get(1).is_some() {
            append(&mut result, &full.as_str()[1..], budget)?;
        } else if let Ok(env) = std::env::var(key) {
            append(&mut result, &env, budget)?;
        } else if let Some(local) = previous.get(key) {
            append(&mut result, local, budget)?;
        }
        start = full.end();
    }
    append(&mut result, &value[start..], budget)?;
    Ok(result)
}

fn text(bytes: &[u8]) -> Result<Cow<'_, str>> {
    match bytes {
        [0xff, 0xfe, rest @ ..] | [0xfe, 0xff, rest @ ..] => {
            let (pairs, extra) = rest.as_chunks::<2>();
            ensure!(extra.is_empty(), "incomplete UTF-16 data");
            let decode = if bytes[0] == 0xff {
                u16::from_le_bytes
            } else {
                u16::from_be_bytes
            };
            let units: Vec<_> = pairs.iter().copied().map(decode).collect();
            Ok(Cow::Owned(String::from_utf16(&units)?))
        }
        _ => Ok(Cow::Borrowed(std::str::from_utf8(
            bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes),
        )?)),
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

fn decode(bytes: &[u8]) -> Result<Value> {
    ensure!(bytes.len() <= MAX_BYTES, "dotenv file too large");
    let source = text(bytes)?.replace("\r\n", "\n").replace('\r', "\n");
    let mut lines = source.split('\n').enumerate();
    let mut env = BTreeMap::new();
    let mut budget = MAX_BYTES;
    let mut paths = 0;
    while let Some((idx, line)) = lines.next() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields = ASSIGN
            .captures(line)
            .with_context(|| format!("invalid dotenv line {}", idx + 1))?;
        let key = &fields[1];
        paths += key.split('.').count();
        ensure!(paths <= 100_000, "too many dotenv keys");
        let raw = fields[2].trim();
        let value = if let Some(quote @ ('\'' | '"')) = raw.chars().next() {
            let mut inner = String::new();
            let mut part = &raw[1..];
            loop {
                let end = part
                    .match_indices(quote)
                    .find(|(i, _)| !part[..*i].ends_with('\\'));
                if let Some((i, _)) = end {
                    inner.push_str(&part[..i]);
                    let rest = part[i + 1..].trim_start();
                    ensure!(
                        rest.is_empty() || rest.starts_with('#'),
                        "invalid quoted value on line {}",
                        idx + 1
                    );
                    break;
                }
                inner.push_str(part);
                inner.push('\n');
                part = lines.next().context("unclosed dotenv quote")?.1;
            }
            if quote == '\'' {
                budget = budget
                    .checked_sub(inner.len())
                    .context("dotenv expansion too large")?;
                inner
            } else {
                let unquoted = inner.replace(r"\n", "\n").replace(r"\r", "\r");
                expand(&UNESCAPE.replace_all(&unquoted, "$1"), &env, &mut budget)?
            }
        } else {
            expand(raw.split('#').next().unwrap().trim_end(), &env, &mut budget)?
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

// Viper formats sequences as a single Go-style string. This format is
// lossy and should not be used for round trips with structured data.
fn display(out: &mut String, value: &Value, depth: usize) -> Result<()> {
    ensure!(depth <= MAX_DEPTH, "dotenv nesting too deep");
    match value {
        Value::Null => out.push_str("<nil>"),
        Value::Bool(b) => write!(out, "{b}")?,
        Value::Number(n) if n.is_f64() => write!(out, "{}", n.as_f64().unwrap())?,
        Value::Number(n) => write!(out, "{n}")?,
        Value::String(s) => out.push_str(s),
        Value::Sequence(seq) => {
            out.push('[');
            for (i, part) in seq.iter().enumerate() {
                if i > 0 {
                    out.push(' ')
                }
                display(out, part, depth + 1)?;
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
                display(out, part, depth + 1)?;
            }
            out.push(']');
        }
        Value::Tagged(_) => anyhow::bail!("unsupported YAML tag in dotenv output"),
    }
    Ok(())
}

pub(super) fn encode(value: &Value) -> Result<String> {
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
        display(&mut out, val, 0)?;
        out.push('\n');
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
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
        assert!(encode(&collision).is_err());
        let collision: Value = serde_yaml_ng::from_str("ss: x\nß: y").unwrap();
        assert!(encode(&collision).is_err());
        assert_eq!(decode(b"A=one\nA=two").unwrap()["a"], "two");
        assert!(decode(&[0xfe, 0xff, 0x41]).is_err());
        assert!(
            !decode(b"bad-key=hidden")
                .unwrap_err()
                .to_string()
                .contains("hidden")
        );
        let collision: Value = serde_yaml_ng::from_str("a: {b: 1}\na_b: 2").unwrap();
        assert!(encode(&collision).is_err());
    }
}

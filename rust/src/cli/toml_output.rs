//! Write Viper's TOML layout directly from the normalized configuration.
//! Arrays of tables get headers, but tables inside a mixed array stay inline.
use anyhow::{Context, Result};
use serde_yaml_ng::{Mapping, Value};
use std::fmt::Write;

fn basic(out: &mut String, bytes: &[u8]) {
    out.push('"');
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '\\' => out.push_str(r"\\"),
                '"' => out.push_str("\\\""),
                '\t' => out.push_str(r"\t"),
                '\r' => out.push_str(r"\r"),
                '\n' => out.push_str(r"\n"),
                '\u{8}' => out.push_str(r"\b"),
                '\u{c}' => out.push_str(r"\f"),
                '\0'..='\u{1f}' | '\u{7f}' => write!(out, "\\u{:04X}", c as u32).unwrap(),
                _ => out.push(c),
            }
        }
        for byte in chunk.invalid() {
            write!(out, "\\u{byte:04X}").unwrap();
        }
    }
    out.push('"');
}

fn quote(out: &mut String, text: &str) {
    if text.bytes().any(|b| b < 32 || matches!(b, 127 | b'\'')) {
        basic(out, text.as_bytes());
    } else {
        out.push('\'');
        out.push_str(text);
        out.push('\'');
    }
}

fn key(out: &mut String, name: &str) {
    if !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        out.push_str(name);
    } else {
        quote(out, name);
    }
}

fn entries(map: &Mapping) -> Result<Vec<(&str, &Value)>> {
    let mut items = Vec::with_capacity(map.len());
    for (name, value) in map {
        items.push((name.as_str().context("expected string key")?, value));
    }
    items.sort_unstable_by_key(|&(name, _)| name);
    Ok(items)
}

fn scalar(out: &mut String, value: &Value) -> Result<()> {
    match value {
        Value::Bool(v) => write!(out, "{v}")?,
        Value::String(text) => quote(out, text),
        Value::Number(n) if n.is_f64() => {
            let f = n.as_f64().unwrap();
            if f.is_nan() {
                out.push_str("nan");
            } else if f.is_infinite() {
                out.push_str(if f.is_sign_negative() { "-inf" } else { "inf" });
            } else {
                let fixed = crate::scalar::decimal(f, true);
                out.push_str(&fixed);
                if !fixed.contains('.') {
                    out.push_str(".0");
                }
            }
        }
        Value::Number(n) => write!(out, "{}", n.as_i64().context("TOML integer out of range")?)?,
        Value::Sequence(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                scalar(out, item)?;
            }
            out.push(']');
        }
        Value::Mapping(map) => {
            out.push('{');
            for (i, (name, child)) in entries(map)?.into_iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                key(out, name);
                out.push_str(" = ");
                scalar(out, child)?;
            }
            out.push('}');
        }
        Value::Tagged(t) if t.tag == "timestamp" => {
            // Preserve local fractional zeros while validating the entire token.
            let text = t.value.as_str().context("invalid timestamp")?;
            text.parse::<toml::value::Datetime>()?;
            out.push_str(text);
        }
        Value::Tagged(t) if t.tag == "binary" => {
            use base64::{Engine, engine::general_purpose::STANDARD};
            let bytes = STANDARD.decode(t.value.as_str().context("invalid binary data")?)?;
            basic(out, &bytes);
        }
        _ => anyhow::bail!("cannot encode value in TOML"),
    }
    Ok(())
}

#[derive(Default)]
struct Document {
    text: String,
    path: String,
    last_header: bool,
}

impl Document {
    fn section(&mut self, map: &Mapping, array: bool) -> Result<()> {
        if !self.text.is_empty() && !self.last_header {
            self.text.push('\n');
        }
        if array {
            writeln!(self.text, "[[{}]]", self.path)?;
        } else {
            writeln!(self.text, "[{}]", self.path)?;
        }
        self.last_header = true;
        self.table(map)
    }

    fn table(&mut self, map: &Mapping) -> Result<()> {
        let mut sections = Vec::new();
        for (name, value) in entries(map)? {
            if value.is_mapping()
                || value
                    .as_sequence()
                    .is_some_and(|a| !a.is_empty() && a.iter().all(Value::is_mapping))
            {
                sections.push((name, value));
                continue;
            }
            key(&mut self.text, name);
            self.text.push_str(" = ");
            scalar(&mut self.text, value)?;
            self.text.push('\n');
            self.last_header = false;
        }
        let len = self.path.len();
        for (name, value) in sections {
            if len > 0 {
                self.path.push('.');
            }
            key(&mut self.path, name);
            if let Value::Sequence(rows) = value {
                for row in rows {
                    self.section(row.as_mapping().context("expected table row")?, true)?;
                }
            } else {
                self.section(value.as_mapping().context("expected table")?, false)?;
            }
            self.path.truncate(len);
        }
        Ok(())
    }
}

pub(super) fn write(tree: &Value) -> Result<String> {
    let mut doc = Document::default();
    doc.table(tree.as_mapping().context("expected a configuration map")?)?;
    Ok(doc.text)
}

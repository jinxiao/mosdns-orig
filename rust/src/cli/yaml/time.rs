//! The Go YAML decoder resolves four time layouts before Viper decodes
//! plugin fields. Quoted dates remain strings unless explicitly tagged.
use anyhow::{Context, Result, ensure};
use regex::Regex;
use serde::{Serialize, Serializer, ser::Error};
use serde_yaml_ng::{
    Value,
    value::{Tag, TaggedValue},
};
use std::sync::LazyLock;

pub(super) fn canonical(raw: &str) -> Option<String> {
    if raw.as_bytes().get(4) != Some(&b'-') {
        return None;
    }
    static DATE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"^([0-9]{4})-([0-9]{1,2})-([0-9]{1,2})",
            r"(?:([Tt]| +)([0-9]{1,2}):([0-9]{1,2}):([0-9]{1,2})",
            r"(?:[.,]([0-9]+))?(Z|[+-][0-9]{2}:[0-9]{2})?)?$"
        ))
        .unwrap()
    });
    let parts = DATE.captures(raw)?;
    let date = jiff::civil::Date::new(
        parts[1].parse().ok()?,
        parts[2].parse().ok()?,
        parts[3].parse().ok()?,
    )
    .ok()?;
    let Some(sep) = parts.get(4) else {
        return Some(format!("{date}T00:00:00Z"));
    };
    let zone = parts.get(9).map(|m| m.as_str());
    if sep.as_str().starts_with(' ') == zone.is_some() {
        return None;
    }
    let h: u8 = parts[5].parse().ok()?;
    let m: u8 = parts[6].parse().ok()?;
    let s: u8 = parts[7].parse().ok()?;
    if h > 23 || m > 59 || s > 59 {
        return None;
    }
    let mut out = format!("{date}T{h:02}:{m:02}:{s:02}");
    if let Some(digits) = parts.get(8) {
        let frac = digits.as_str()[..digits.len().min(9)].trim_end_matches('0');
        if !frac.is_empty() {
            out.push('.');
            out.push_str(frac);
        }
    }
    if let Some(z) = zone.filter(|z| *z != "Z") {
        let hours: u8 = z[1..3].parse().ok()?;
        let minutes: u8 = z[4..6].parse().ok()?;
        if hours > 24 || minutes > 60 {
            return None;
        }
        if hours + minutes != 0 {
            out.push_str(&format!(
                "{}{:02}:{:02}",
                &z[..1],
                hours + minutes / 60,
                minutes % 60
            ));
            return Some(out);
        }
    }
    out.push('Z');
    Some(out)
}

pub(in crate::cli) fn display(text: &str) -> String {
    let local = text.replacen('T', " ", 1);
    if let Some(t) = local.strip_suffix('Z') {
        return format!("{t} +0000 UTC");
    }
    let (time, zone) = local.split_at(local.len() - 6);
    let offset = zone.replace(':', "");
    format!("{time} {offset} {offset}")
}

// The second parse changes a byte only in generated time or binary tokens.
// This keeps alias and merge handling in the YAML parser, without a reserved
// marker that could collide with ordinary text. Compare before folding keys.
pub(super) fn resolve(value: &mut Value, mask: &Value, target: &str) -> Result<()> {
    match (value, mask) {
        (Value::Mapping(items), Value::Mapping(other)) => {
            for (key, child) in items {
                resolve(
                    child,
                    other.get(key).context("inconsistent timestamp key")?,
                    target,
                )?;
            }
        }
        (Value::Sequence(items), Value::Sequence(other)) => {
            ensure!(
                items.len() == other.len(),
                "inconsistent timestamp sequence"
            );
            for (child, check) in items.iter_mut().zip(other) {
                resolve(child, check, target)?;
            }
        }
        (item @ Value::String(_), Value::String(check)) if item.as_str() != Some(check) => {
            let text = item.as_str().unwrap();
            if let Some(encoded) = text.strip_prefix('B')
                && check.strip_prefix('Y') == Some(encoded)
            {
                // Literal blocks can retain their final line break.
                *item = Value::Tagged(Box::new(TaggedValue {
                    tag: Tag::new("binary"),
                    value: encoded.trim_end_matches(['\r', '\n']).into(),
                }));
                return Ok(());
            }
            ensure!(
                text.len() >= 20
                    && text.as_bytes()[0].is_ascii_digit()
                    && check.strip_prefix('X') == text.get(1..),
                "invalid timestamp marker"
            );
            match target {
                "" => anyhow::bail!("expected a configuration field, got a YAML timestamp"),
                "json" => ensure!(
                    text.ends_with('Z') || &text[text.len() - 5..text.len() - 3] < "24",
                    "timestamp timezone out of range"
                ),
                "env" | "dotenv" => *item = display(text).into(),
                _ => {
                    *item = Value::Tagged(Box::new(TaggedValue {
                        tag: Tag::new("timestamp"),
                        value: std::mem::take(item),
                    }))
                }
            }
        }
        _ => {}
    }
    Ok(())
}

// Serialize globally tagged YAML dates, retaining
// the distinction from a string with exactly the same RFC3339 spelling.
pub(in crate::cli) struct Output<'a>(pub(in crate::cli) &'a Value);
impl Serialize for Output<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Value::Mapping(m) => serializer.collect_map(m.iter().map(|(k, v)| (k, Output(v)))),
            Value::Sequence(seq) => serializer.collect_seq(seq.iter().map(Output)),
            Value::Tagged(t) if t.tag == "binary" => {
                let text = t
                    .value
                    .as_str()
                    .ok_or_else(|| S::Error::custom("invalid binary data"))?;
                serde_saphyr::Tagged(text, Some("tag:yaml.org,2002:binary".into()))
                    .serialize(serializer)
            }
            Value::Tagged(t) if t.tag == "timestamp" => {
                let text = t
                    .value
                    .as_str()
                    .ok_or_else(|| S::Error::custom("invalid timestamp"))?;
                serde_saphyr::Tagged(text, Some("tag:yaml.org,2002:timestamp".into()))
                    .serialize(serializer)
            }
            // Go formats YAML floats with the shortest %g spelling.
            // Below 1e6 an integral float is read back as an integer
            // (including -0). Keep the original type until this point.
            Value::Number(n) if n.is_f64() => {
                let f = n.as_f64().unwrap();
                if f.abs() < 1e6 && f.fract() == 0.0 {
                    serializer.serialize_i64(f as i64)
                } else {
                    serializer.serialize_f64(f)
                }
            }
            other => other.serialize(serializer),
        }
    }
}

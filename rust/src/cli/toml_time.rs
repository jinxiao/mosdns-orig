//! TOML local time retains its fractional precision, unlike a time with a
//! UTC offset. Read spans from the parser, never infer a type from user keys.
use super::yaml;
use anyhow::{Context, Result, ensure};
use serde_yaml_ng::{
    Value,
    value::{Tag, TaggedValue},
};
use std::ops::Range;
use toml_edit::{Datetime, Document, Item, Offset, Value as Scalar};

fn walk(
    value: &mut Value,
    source: &Item,
    f: &mut impl FnMut(&mut Value, &Datetime, Range<usize>) -> Result<()>,
) -> Result<()> {
    if let Some(dt) = source.as_datetime() {
        return f(
            value,
            dt,
            source.span().context("missing TOML datetime span")?,
        );
    }
    match value {
        Value::Mapping(m) => {
            for (k, v) in m {
                let name = k.as_str().context("invalid TOML key")?;
                walk(v, source.get(name).context("unknown TOML field")?, f)?;
            }
        }
        Value::Sequence(items) => {
            for (i, v) in items.iter_mut().enumerate() {
                walk(v, source.get(i).context("unknown TOML element")?, f)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn format_date(mut dt: Datetime, raw: &str, target: &str) -> Result<Value> {
    ensure!(
        !target.is_empty(),
        "expected a configuration field, got a TOML datetime"
    );
    if let Some(t) = &mut dt.time {
        ensure!(t.second.unwrap_or(0) < 60, "invalid TOML second");
        t.second.get_or_insert(0);
        if t.nanosecond == Some(0) {
            t.nanosecond = None;
        }
    }
    if dt.offset == Some(Offset::Custom { minutes: 0 }) {
        dt.offset = Some(Offset::Z);
    }
    let mut text = dt.to_string();
    if dt.offset.is_some() {
        if matches!(target, "env" | "dotenv") {
            return Ok(yaml::display(&text).into());
        }
    } else if let Some((_, fraction)) = raw.split_once('.') {
        text.truncate(text.find('.').unwrap_or(text.len()));
        text.push('.');
        text.push_str(&fraction[..fraction.len().min(9)]);
    }
    if target == "toml" || (dt.offset.is_some() && matches!(target, "yaml" | "yml")) {
        return Ok(Value::Tagged(Box::new(TaggedValue {
            tag: Tag::new("timestamp"),
            value: text.into(),
        })));
    }
    Ok(text.into())
}

fn decode(item: &Item, data: &str, target: &str, depth: usize) -> Result<Value> {
    ensure!(
        depth <= super::settings::MAX_DEPTH,
        "configuration nesting too deep"
    );
    if let Some(table) = item.as_table_like() {
        let mut map = serde_yaml_ng::Mapping::with_capacity(table.len());
        for (k, v) in table.iter() {
            map.insert(k.into(), decode(v, data, target, depth + 1)?);
        }
        return Ok(Value::Mapping(map));
    }
    let count = match item {
        Item::ArrayOfTables(array) => array.len(),
        Item::Value(Scalar::Array(array)) => array.len(),
        Item::Value(Scalar::String(s)) => return Ok(s.value().as_str().into()),
        Item::Value(Scalar::Boolean(b)) => return Ok((*b.value()).into()),
        Item::Value(Scalar::Integer(n)) => return Ok((*n.value()).into()),
        Item::Value(Scalar::Float(f)) => return Ok((*f.value()).into()),
        Item::Value(Scalar::Datetime(dt)) => {
            let raw = dt
                .span()
                .and_then(|r| data.get(r))
                .context("missing TOML datetime span")?;
            return format_date(*dt.value(), raw, target);
        }
        _ => anyhow::bail!("unsupported TOML value"),
    };
    let mut seq = Vec::with_capacity(count);
    for i in 0..count {
        seq.push(decode(
            item.get(i).context("unknown TOML element")?,
            data,
            target,
            depth + 1,
        )?);
    }
    Ok(Value::Sequence(seq))
}

pub(super) fn read(data: &str, target: &str) -> Result<Value> {
    let doc = Document::parse(data).map_err(|_| anyhow::anyhow!("invalid TOML document"))?;
    decode(doc.as_item(), data, target, 0)
}

fn precise(value: &Value) -> bool {
    match value {
        Value::Tagged(t) => {
            t.tag == "timestamp"
                && t.value
                    .as_str()
                    .is_some_and(|s| s.contains('.') && s.ends_with('0'))
        }
        Value::Mapping(m) => m.values().any(precise),
        Value::Sequence(items) => items.iter().any(precise),
        _ => false,
    }
}

pub(super) fn write(tree: &mut Value) -> Result<String> {
    let text = toml::to_string_pretty(&yaml::Output::<true>(tree))?;
    if !precise(tree) {
        return Ok(text);
    }
    // The TOML formatter strips trailing fractional zeros. Restore them
    // only on the corresponding typed datetime, never on matching strings.
    let doc = Document::parse(&text).map_err(|_| anyhow::anyhow!("invalid TOML output"))?;
    let mut replacements = Vec::new();
    walk(tree, doc.as_item(), &mut |v, dt, range| {
        if let Value::Tagged(t) = v
            && let Some(s) = t.value.as_str()
            && dt.offset.is_none()
            && s != &text[range.clone()]
        {
            ensure!(s.parse::<Datetime>()? == *dt, "inconsistent TOML datetime");
            replacements.push((range, s.to_owned()));
        }
        Ok(())
    })?;
    replacements.sort_unstable_by_key(|(range, _)| range.start);
    let mut out = String::new();
    let mut last = 0;
    for (range, new) in replacements {
        ensure!(last <= range.start, "overlapping TOML dates");
        out.push_str(&text[last..range.start]);
        out.push_str(&new);
        last = range.end;
    }
    out.push_str(&text[last..]);
    Ok(out)
}

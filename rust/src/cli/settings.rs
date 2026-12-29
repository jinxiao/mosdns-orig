//! Viper treats dots as path separators in the settings tree. A list
//! is a leaf in that tree, even when its elements are themselves maps.
use anyhow::{Context, Result, ensure};
use serde_yaml_ng::{Mapping, Value, mapping::Entry};

pub(crate) const LOAD_DEPTH: usize = 32;
pub(super) const MAX_DEPTH: usize = 64;
// Count only newly allocated path components, not existing mappings,
// ordinary field names, or the elements of potentially large rule lists.
const MAX_PARENTS: usize = 100_000;

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Target {
    Load,
    Yaml,
    Json,
    Toml,
    Other,
}

pub(crate) fn prepare(root: &mut Value, target: Target, json: bool) -> Result<()> {
    if root.is_null() {
        *root = Value::Mapping(Mapping::new());
    }
    let mut remaining = MAX_PARENTS;
    visit(root, target, json, true, 0, &mut remaining)
}

pub(crate) fn lowercase(map: &mut Mapping) -> Result<()> {
    // Avoid rebuilding maps of ordinary lowercase plugin options.
    if map.keys().all(|k| {
        matches!(k, Value::String(key)
        if key.bytes().all(|b| b.is_ascii() && !b.is_ascii_uppercase()))
    }) {
        return Ok(());
    }
    let mut normalized = Mapping::with_capacity(map.len());
    for (key, value) in std::mem::take(map) {
        // Nested YAML keys are resolved before Viper converts them to
        // strings. This also applies when a key is a scalar alias.
        let mut key = match key {
            Value::String(s) => s,
            Value::Bool(b) => b.to_string(),
            Value::Null => String::new(),
            Value::Number(n) if n.as_f64() == Some(f64::INFINITY) => "+inf".to_owned(),
            Value::Number(n) if n.is_f64() => n.as_f64().unwrap().to_string(),
            Value::Number(n) => n.to_string(),
            _ => anyhow::bail!("expected a configuration key"),
        };
        if key.is_ascii() {
            key.make_ascii_lowercase();
        } else {
            key = crate::sets::lower(&key).into_owned();
        }
        ensure!(
            normalized.insert(Value::String(key), value).is_none(),
            "duplicate configuration key"
        );
    }
    *map = normalized;
    Ok(())
}

fn visit(
    value: &mut Value,
    target: Target,
    json: bool,
    settings: bool,
    depth: usize,
    remaining: &mut usize,
) -> Result<()> {
    let within_limit = if target == Target::Load {
        depth < LOAD_DEPTH
    } else {
        depth <= MAX_DEPTH
    };
    ensure!(within_limit, "configuration nesting too deep");
    match value {
        Value::Mapping(map) => {
            lowercase(map)?;
            let mut dotted = false;
            for (key, child) in map.iter_mut() {
                let mut levels = 1;
                if settings {
                    let key = key.as_str().context("expected a configuration key")?;
                    levels = key.split('.').count();
                    dotted |= levels > 1;
                }
                visit(child, target, json, settings, depth + levels, remaining)?;
            }
            // Leave validation of unknown fields and null defaults to
            // the configuration decoder when starting a server.
            if target != Target::Load {
                map.retain(|_, child| {
                    !((settings || target == Target::Toml) && child.is_null()
                        || settings && child.as_mapping().is_some_and(Mapping::is_empty))
                });
            }
            if dotted {
                let old = std::mem::take(map);
                for (key, item) in old {
                    let name = key.as_str().context("expected a configuration key")?;
                    let mut dst = &mut *map;
                    let mut path = name.split('.').peekable();
                    while let Some(part) = path.next() {
                        ensure!(!part.is_empty(), "empty configuration path component");
                        if path.peek().is_none() {
                            merge(dst, part.into(), item)?;
                            break;
                        }
                        let parent = match dst.entry(part.into()) {
                            Entry::Occupied(e) => e.into_mut(),
                            Entry::Vacant(e) => {
                                *remaining = remaining
                                    .checked_sub(1)
                                    .context("too many dotted configuration paths")?;
                                e.insert(Value::Mapping(Mapping::new()))
                            }
                        };
                        dst = parent
                            .as_mapping_mut()
                            .context("conflicting configuration paths")?;
                    }
                }
            }
        }
        // Loading folds keys inside lists during weak type conversion.
        // Only standalone format conversion needs a separate list walk.
        Value::Sequence(seq) if target != Target::Load => {
            for child in seq {
                visit(child, target, json, false, depth + 1, remaining)?;
            }
        }
        Value::Number(n) if target == Target::Json && n.is_f64() => {
            ensure!(
                n.as_f64().is_some_and(f64::is_finite),
                "non-finite JSON number"
            );
        }
        Value::Number(n) if target == Target::Yaml && n.is_f64() => {
            // Go writes -0 as an integer in YAML. Both decoders read
            // that token as 0. Never rewrite quoted text or block scalars.
            if n.as_f64() == Some(0.0) {
                *value = 0.into();
            }
        }
        Value::Number(n) if target == Target::Toml && json && !n.is_f64() => {
            *value = Value::from(n.as_f64().context("invalid JSON number")?);
        }
        _ => {}
    }
    Ok(())
}

// Only disjoint leaves may share a parent. Do not silently overwrite a
// setting based on the iteration order of a source mapping.
fn merge(dst: &mut Mapping, key: Value, item: Value) -> Result<()> {
    if let Some(existing) = dst.get_mut(&key) {
        let (Value::Mapping(parent), Value::Mapping(children)) = (existing, item) else {
            anyhow::bail!("conflicting configuration paths");
        };
        for (k, v) in children {
            merge(parent, k, v)?;
        }
    } else {
        dst.insert(key, item);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn yaml(s: &str) -> Value {
        serde_yaml_ng::from_str(s).unwrap()
    }

    #[test]
    fn dotted_paths_merge_without_overwrites() {
        for raw in [
            "Log.Buffer.Enabled: true\nlog: {buffer: {size: 8}}",
            "LOG: {Buffer: {size: 8}}\nlog.buffer.enabled: true",
        ] {
            let mut value = yaml(raw);
            prepare(&mut value, Target::Load, false).unwrap();
            assert_eq!(value, yaml("log: {buffer: {enabled: true, size: 8}}"));
        }
        for raw in [
            "log: {Level: warn}\nLOG.level: info",
            "Log.Level: warn\nlog: {level: info}",
            "log: true\nlog.level: info",
            "log.level: info\nlog: true",
            "log: {level: warn, LEVEL: info}",
            "log..level: info",
        ] {
            for mode in [Target::Load, Target::Other] {
                assert!(prepare(&mut yaml(raw), mode, false).is_err(), "{raw}");
            }
        }
    }

    #[test]
    fn only_new_parents_use_the_dotted_key_budget() {
        let mut value = yaml("a.b.c: 1\na.b.d: 2\nlist: [{a.b.c: null},{}]");
        let mut remaining = 2;
        visit(&mut value, Target::Other, false, true, 0, &mut remaining).unwrap();
        assert_eq!(remaining, 0);
        assert_eq!(
            value,
            yaml("a: {b: {c: 1, d: 2}}\nlist: [{a.b.c: null},{}]")
        );
        let mut value = yaml("a.b: 1\nc.d: 2");
        assert!(visit(&mut value, Target::Load, false, true, 0, &mut 1).is_err());
        for (mode, limit) in [(Target::Load, LOAD_DEPTH - 1), (Target::Yaml, MAX_DEPTH)] {
            for n in [limit, limit + 1] {
                let mut raw = yaml(&format!("{}k: 1", "x.".repeat(n - 1)));
                assert_eq!(prepare(&mut raw, mode, false).is_ok(), n == limit);
            }
        }
    }
}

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

// Viper flattens a map under "" without adding a separator. An ordinary
// leaf x then looks up the root's x, which is handled by the normal pass.
// A leaf named .x looks up x under the empty root. An entirely empty path
// selects the whole map. Do this before the regular dotted-path expansion.
fn select_empty_root(
    root: &mut Mapping,
    target: Target,
    remaining: &mut usize,
    mut budget: usize,
) -> Result<std::collections::BTreeSet<String>> {
    use std::collections::BTreeSet;
    let mut paths = BTreeSet::new();
    if !root.get("").is_some_and(Value::is_mapping) {
        return Ok(paths);
    }
    let mut source = root.remove("").context("missing empty root")?;
    // Normalize key types and check depth even for discarded branches.
    let check = if target == Target::Load {
        target
    } else {
        Target::Other
    };
    visit(&mut source, check, false, false, 1, remaining)?;

    fn charge(budget: &mut usize, len: usize) -> Result<()> {
        *budget = budget
            .checked_sub(len + 1)
            .context("empty root path budget exceeded")?;
        Ok(())
    }
    fn collect(
        value: &Value,
        prefix: &str,
        paths: &mut BTreeSet<String>,
        budget: &mut usize,
    ) -> Result<()> {
        if let Some(map) = value.as_mapping() {
            for (k, child) in map {
                let name = k.as_str().context("expected a configuration key")?;
                if prefix.is_empty() && !name.is_empty() && !name.starts_with('.') {
                    continue;
                }
                charge(budget, prefix.len() + name.len())?;
                let path = if prefix.is_empty() {
                    name.to_owned()
                } else {
                    format!("{prefix}.{name}")
                };
                collect(child, &path, paths, budget)?;
            }
        } else {
            paths.insert(prefix.to_owned());
        }
        Ok(())
    }
    // Try the longest literal key first, then progressively shorter
    // prefixes. Distinct path spellings can index the same list item.
    fn lookup<'a>(value: &'a Value, path: &str, budget: &mut usize) -> Result<Option<&'a Value>> {
        for end in std::iter::once(path.len()).chain(path.rmatch_indices('.').map(|(i, _)| i)) {
            let prefix = &path[..end];
            charge(budget, prefix.len())?;
            let child = match value {
                Value::Mapping(m) => m.get(prefix),
                Value::Sequence(seq) => prefix
                    .parse::<isize>()
                    .ok()
                    .and_then(|n| usize::try_from(n).ok())
                    .and_then(|n| seq.get(n)),
                _ => return Ok(None),
            };
            if let Some(child) = child.filter(|v| !v.is_null()) {
                if end == path.len() {
                    return Ok(Some(child));
                }
                if let Some(item) = lookup(child, &path[end + 1..], budget)? {
                    return Ok(Some(item));
                }
            }
        }
        Ok(None)
    }
    // Bound amplification before copying an indexed value, including
    // child maps and lists with short or empty scalar payloads.
    fn account(value: &Value, budget: &mut usize) -> Result<()> {
        charge(budget, std::mem::size_of::<Value>())?;
        match value {
            Value::String(s) => charge(budget, s.len())?,
            Value::Mapping(m) => {
                for (k, v) in m {
                    account(k, budget)?;
                    account(v, budget)?;
                }
            }
            Value::Sequence(seq) => {
                for v in seq {
                    account(v, budget)?;
                }
            }
            Value::Tagged(t) => account(&t.value, budget)?,
            _ => (),
        }
        Ok(())
    }
    collect(&source, "", &mut paths, &mut budget)?;
    if paths.contains("") {
        root.insert("".into(), source);
        return Ok(BTreeSet::from([String::new()]));
    }
    let mut selected = BTreeSet::new();
    let mut visible = Value::Mapping(std::mem::take(root));
    for name in paths {
        if let Some(path) = name.strip_prefix('.')
            && lookup(&visible, &name, &mut budget)?.is_none()
            && let Some(item) = lookup(&source, path, &mut budget)?
        {
            account(item, &mut budget)?;
            visible[&name] = item.clone();
            selected.insert(name);
        }
    }
    if let Value::Mapping(m) = visible {
        *root = m;
    }
    Ok(selected)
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
            let selected = if depth == 0 {
                select_empty_root(
                    map,
                    target,
                    remaining,
                    serde_saphyr::Budget::default().max_total_scalar_bytes,
                )?
            } else {
                Default::default()
            };
            for (key, child) in map.iter_mut() {
                let mut levels = 1;
                if settings {
                    let key = key.as_str().context("expected a configuration key")?;
                    levels = key.split('.').count();
                    dotted |= levels > 1;
                }
                let expand = settings && !selected.contains(key.as_str().unwrap_or_default());
                visit(child, target, json, expand, depth + levels, remaining)?;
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
                        if target == Target::Load {
                            ensure!(!part.is_empty(), "empty configuration path component");
                        }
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
        ] {
            for mode in [Target::Load, Target::Other] {
                assert!(prepare(&mut yaml(raw), mode, false).is_err(), "{raw}");
            }
        }
    }

    #[test]
    fn empty_segments_respect_loading_and_budget_limits() {
        let mut value = yaml("log..level: info");
        assert!(prepare(&mut value, Target::Load, false).is_err());
        for target in [Target::Other, Target::Json, Target::Yaml, Target::Toml] {
            let mut v = yaml("a..b: x");
            assert!(visit(&mut v, target, false, true, 0, &mut 1).is_err());
            let mut v = yaml("a..b: x");
            visit(&mut v, target, false, true, 0, &mut 2).unwrap();
            assert_eq!(v, yaml("a: {'': {b: x}}"));
        }
    }

    #[test]
    fn repeated_empty_root_paths_have_a_byte_limit() {
        let mut source = Mapping::new();
        source.insert(
            "x".into(),
            Value::Sequence(vec![Value::String("x".repeat(1024))]),
        );
        // All spellings select index zero. Reject before blindly cloning
        // a large scalar for every name.
        for n in 1..=8 {
            source.insert(format!(".x.{}", "0".repeat(n)).into(), 1.into());
        }
        let mut root = Mapping::new();
        root.insert("".into(), Value::Mapping(source));
        let mut remaining = MAX_PARENTS;
        let err = select_empty_root(&mut root, Target::Json, &mut remaining, 4096).unwrap_err();
        assert!(err.to_string().contains("empty root path budget"));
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

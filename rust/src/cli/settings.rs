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

pub(crate) fn prepare(root: &mut Value, target: Target) -> Result<()> {
    if root.is_null() {
        *root = Value::Mapping(Mapping::new());
    }
    if needs_selection(root, 0) {
        select_maps(root)?;
    }
    let mut remaining = MAX_PARENTS;
    visit(root, target, true, 0, &mut remaining)?;
    if target != Target::Load {
        clear_selection(root);
    }
    Ok(())
}

pub(crate) fn lowercase(map: &mut Mapping) -> Result<()> {
    lowercase_at(map, 0)
}

fn lowercase_at(map: &mut Mapping, depth: usize) -> Result<()> {
    for (key, mut value) in fold_keys(map)? {
        check_duplicate(map, &key, &mut value, depth + 1)?;
    }
    Ok(())
}

fn check_duplicate(map: &mut Mapping, key: &str, value: &mut Value, depth: usize) -> Result<()> {
    let original = map.get_mut(key).context("duplicate configuration key")?;
    ensure!(
        equivalent(original, value, depth)?,
        "duplicate configuration key"
    );
    Ok(())
}

fn key_name(key: Value) -> Result<String> {
    // Nested YAML keys are resolved before Viper converts them to
    // strings. This also applies when a key is a scalar alias.
    let mut key = match key {
        Value::String(s) => s,
        Value::Bool(b) => b.to_string(),
        Value::Null => String::new(),
        Value::Number(n) if n.is_f64() => crate::scalar::decimal(n.as_f64().unwrap(), true),
        Value::Number(n) => n.to_string(),
        _ => anyhow::bail!("expected a configuration key"),
    };
    if key.is_ascii() {
        key.make_ascii_lowercase();
    } else {
        key = crate::case::lower(&key).into_owned();
    }
    Ok(key)
}

// Keep duplicates until both subtrees have been normalized. Ordinary
// maps allocate no side storage and retain the fast path below.
fn fold_keys(map: &mut Mapping) -> Result<Vec<(String, Value)>> {
    let mut duplicates = Vec::new();
    // Avoid rebuilding maps of ordinary lowercase plugin options.
    if map.keys().all(|k| {
        matches!(k, Value::String(key)
        if key.bytes().all(|b| b.is_ascii() && !b.is_ascii_uppercase()))
    }) {
        return Ok(duplicates);
    }
    let mut normalized = Mapping::with_capacity(map.len());
    for (key, value) in std::mem::take(map) {
        let key = key_name(key)?;
        match normalized.entry(Value::String(key)) {
            Entry::Vacant(entry) => {
                entry.insert(value);
            }
            Entry::Occupied(entry) => {
                let key = entry
                    .key()
                    .as_str()
                    .context("expected a configuration key")?;
                duplicates.push((key.to_owned(), value));
            }
        }
    }
    *map = normalized;
    Ok(duplicates)
}

// Case folding may expose a repeated setting. Viper can pick either value
// when more than one spelling folds onto the same key. Only collapse values
// that agree, including their types, list order and floating-point sign.
fn equivalent(left: &mut Value, right: &mut Value, depth: usize) -> Result<bool> {
    ensure!(depth <= MAX_DEPTH, "configuration nesting too deep");
    match (left, right) {
        (Value::Mapping(a), Value::Mapping(b)) => {
            lowercase_at(a, depth)?;
            lowercase_at(b, depth)?;
            if a.len() != b.len() {
                return Ok(false);
            }
            for (key, x) in a {
                let Some(y) = b.get_mut(key) else {
                    return Ok(false);
                };
                if !equivalent(x, y, depth + 1)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        (Value::Sequence(a), Value::Sequence(b)) => {
            if a.len() != b.len() {
                return Ok(false);
            }
            for (x, y) in a.iter_mut().zip(b) {
                if !equivalent(x, y, depth + 1)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        (Value::Number(a), Value::Number(b)) if a.is_f64() && b.is_f64() => {
            Ok(a.as_f64().map(f64::to_bits) == b.as_f64().map(f64::to_bits))
        }
        (Value::Tagged(a), Value::Tagged(b)) => {
            Ok(a.tag == b.tag && equivalent(&mut a.value, &mut b.value, depth + 1)?)
        }
        (a, b) => Ok(a == b),
    }
}

// Skip the flattened path index entirely on ordinary configurations.
// A list is a leaf, even if its entries have dotted names.
fn needs_selection(value: &Value, depth: usize) -> bool {
    depth < MAX_DEPTH
        && value.as_mapping().is_some_and(|m| {
            m.iter().any(|(k, v)| {
                k.as_str()
                    .is_none_or(|name| name.contains('.') || (depth == 0 && name.is_empty()))
                    || needs_selection(v, depth + 1)
            })
        })
}

// Viper enumerates leaf paths before looking up their values. A path
// from a null or a shorter spelling may resolve to an entire map. Mark
// it before expanding dots or pruning nulls inside that map. Components
// are ranked by length from the root, so "a.b" outranks "a" then "b".
fn select_maps(root: &mut Value) -> Result<()> {
    use std::collections::HashMap;
    fn walk(
        value: &mut Value,
        path: &mut String,
        parts: &mut Vec<usize>,
        budget: &mut usize,
        action: &mut impl FnMut(&str, &[usize], &mut Value) -> Result<()>,
    ) -> Result<()> {
        let Value::Mapping(map) = value else {
            return Ok(());
        };
        ensure!(
            parts.len() < MAX_DEPTH || map.is_empty(),
            "configuration nesting too deep"
        );
        for (key, child) in map {
            let name = match key {
                Value::String(s) => crate::case::lower(s),
                _ => key_name(key.clone())?.into(),
            };
            let len = path.len();
            if len > 0 {
                path.push('.');
            }
            path.push_str(&name);
            parts.push(name.len());
            *budget = budget
                .checked_sub(path.len() + parts.len() + 1)
                .context("settings path budget exceeded")?;
            action(path, parts, child)?;
            walk(child, path, parts, budget, action)?;
            parts.pop();
            path.truncate(len);
        }
        Ok(())
    }
    let mut path = String::new();
    let mut parts = Vec::new();
    let limit = serde_saphyr::Budget::default().max_total_scalar_bytes;
    #[derive(Default)]
    struct Choice {
        enumerated: bool,
        winner: Vec<usize>,
    }
    let mut choices = HashMap::<String, Choice>::new();
    let mut budget = limit;
    walk(
        root,
        &mut path,
        &mut parts,
        &mut budget,
        &mut |name, rank, v| {
            if v.is_mapping() || rank.len() > 1 || name.contains('.') {
                // The empty root contributes names to AllKeys but cannot
                // override values from the root. Null never wins a lookup.
                let choice = choices.entry(name.to_owned()).or_default();
                choice.enumerated |= !v.is_mapping();
                if !v.is_null() && rank[0] != 0 && rank > choice.winner.as_slice() {
                    choice.winner = rank.to_vec();
                }
            }
            Ok(())
        },
    )?;
    choices.retain(|_, c| c.enumerated && !c.winner.is_empty());
    if choices.is_empty() {
        return Ok(());
    }
    budget = limit;
    walk(
        root,
        &mut path,
        &mut parts,
        &mut budget,
        &mut |name, rank, v| {
            if rank[0] != 0
                && v.is_mapping()
                && choices
                    .get(name)
                    .is_some_and(|choice| rank == choice.winner)
            {
                *v = whole_map(std::mem::take(v));
            }
            Ok(())
        },
    )
}

fn clear_selection(value: &mut Value) {
    if let Value::Tagged(t) = value
        && t.tag == WHOLE_MAP
    {
        *value = std::mem::take(&mut t.value);
    }
    if let Value::Mapping(m) = value {
        for child in m.values_mut() {
            clear_selection(child);
        }
    }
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
    visit(&mut source, check, false, 1, remaining)?;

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
        Value::Tagged(t) if t.tag == WHOLE_MAP => {
            // A selected map is a literal value, just like a list item.
            // Expand no internal dots before unknown-field validation.
            visit(&mut t.value, target, false, depth, remaining)?;
        }
        Value::Mapping(map) => {
            let duplicates = fold_keys(map)?;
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
            let mut normalize = |key: &str, child: &mut Value| -> Result<usize> {
                let mut levels = 1;
                if settings {
                    levels = key.split('.').count();
                    dotted |= levels > 1;
                }
                let expand = settings && !selected.contains(key);
                visit(child, target, expand, depth + levels, remaining)?;
                if settings
                    && !expand
                    && target != Target::Load
                    && matches!(child, Value::Mapping(_))
                {
                    *child = whole_map(std::mem::take(child));
                }
                Ok(depth + levels)
            };
            for (key, child) in map.iter_mut() {
                normalize(key.as_str().context("expected a configuration key")?, child)?;
            }
            for (key, mut child) in duplicates {
                let level = normalize(&key, &mut child)?;
                check_duplicate(map, &key, &mut child, level)?;
            }
            // On load, preserve empty fields through path expansion so
            // config decoding can distinguish IsSet from a missing key.
            if target != Target::Load {
                map.retain(|_, child| {
                    !((settings || target == Target::Toml) && child.is_null()
                        || settings && matches!(child, Value::Mapping(m) if m.is_empty()))
                });
            }
            if dotted {
                let mut old: Vec<_> = std::mem::take(map).into_iter().collect();
                // Viper looks up the longest literal prefix first. Two
                // names can overlap here only if one is a dotted prefix
                // of the other. Merge that shorter prefix first, so the
                // longer one supplies the final non-null leaf.
                old.sort_by_cached_key(|(k, _)| {
                    k.as_str().unwrap_or_default().matches('.').count()
                });
                for (key, item) in old {
                    let name = key.as_str().context("expected a configuration key")?;
                    let mut dst = &mut *map;
                    let mut path = name.split('.').peekable();
                    let mut inside_whole_map = false;
                    while let Some(part) = path.next() {
                        if target == Target::Load {
                            ensure!(!part.is_empty(), "empty configuration path component");
                        }
                        // A later dotted key wasn't part of the original map.
                        // Omit a missing branch if it adds no leaf settings.
                        if inside_whole_map && target != Target::Load {
                            // Keep the complete selected value regardless of
                            // the order of other literal paths in the input.
                            break;
                        }
                        if inside_whole_map && !dst.contains_key(part) && !has_leaf(&item) {
                            ensure!(
                                path.all(|p| !p.is_empty()),
                                "empty configuration path component"
                            );
                            break;
                        }
                        if path.peek().is_none() {
                            merge(dst, part.into(), item, target)?;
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
                        if target == Target::Load && parent.is_null() {
                            *parent = Value::Mapping(Mapping::new());
                        }
                        inside_whole_map |=
                            matches!(parent, Value::Tagged(t) if t.tag == WHOLE_MAP);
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
                visit(child, target, false, depth + 1, remaining)?;
            }
        }
        // The JSON writer checks finiteness on the final tree. A
        // non-finite number here may be replaced by a longer literal key.
        _ => {}
    }
    Ok(())
}

// Lists, including empty lists, are leaves. Do not visit their elements.
fn has_leaf(value: &Value) -> bool {
    match value {
        Value::Mapping(map) => map.values().any(has_leaf),
        Value::Null => false,
        _ => true,
    }
}

// When a dotted and a nested spelling refer to a null and a map,
// Viper enumerates the null path as a leaf, but Get returns the map.
// Keep that whole map for typed decoding, including empty/unknown fields.
// This marker exists only between path expansion and settings pruning.
// YAML input tags have already been resolved by the reader.
pub(crate) const WHOLE_MAP: &str = "mosdns-internal-whole-map";

fn whole_map(value: Value) -> Value {
    use serde_yaml_ng::value::{Tag, TaggedValue};
    Value::Tagged(Box::new(TaggedValue {
        tag: Tag::new(WHOLE_MAP),
        value,
    }))
}

// Equal spellings after case folding have already passed check_duplicate.
// Overlapping subtrees arrive in order of increasing literal prefix length.
// An array is one leaf, even if it contains records with dotted keys.
fn merge(dst: &mut Mapping, key: Value, item: Value, target: Target) -> Result<()> {
    if let Some(existing) = dst.get_mut(&key) {
        match (existing, item) {
            (Value::Tagged(t), right)
                if t.tag == WHOLE_MAP && (target != Target::Load || right.is_null()) => {}
            (left, Value::Tagged(t))
                if t.tag == WHOLE_MAP && (target != Target::Load || !left.is_mapping()) =>
            {
                *left = Value::Tagged(t);
            }
            (Value::Mapping(parent), Value::Mapping(children)) => {
                for (k, v) in children {
                    merge(parent, k, v, target)?;
                }
            }
            (left @ Value::Null, right @ Value::Mapping(_)) if target == Target::Load => {
                *left = whole_map(right);
            }
            (left @ Value::Mapping(_), Value::Null) if target == Target::Load => {
                *left = whole_map(std::mem::take(left));
            }
            (left, right)
                if target == Target::Load
                    && !right.is_mapping()
                    && !right.is_null()
                    && !has_leaf(left) =>
            {
                *left = right;
            }
            (left, Value::Null) if target == Target::Load && !left.is_mapping() => {}
            (left, right) if !left.is_mapping() && !right.is_mapping() && !right.is_null() => {
                *left = right;
            }
            (left, mut right) => {
                ensure!(
                    equivalent(left, &mut right, 0)?,
                    "conflicting configuration paths"
                );
            }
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
    fn dotted_paths_merge_by_literal_prefix() {
        for raw in [
            "Log.Buffer.Enabled: true\nlog: {buffer: {size: 8}}",
            "LOG: {Buffer: {size: 8}}\nlog.buffer.enabled: true",
        ] {
            let mut value = yaml(raw);
            prepare(&mut value, Target::Load).unwrap();
            assert_eq!(value, yaml("log: {buffer: {enabled: true, size: 8}}"));
        }
        for raw in [
            "log: {Level: warn}\nLOG.level: info",
            "Log.Level: info\nlog: {level: warn}",
        ] {
            for mode in [
                Target::Load,
                Target::Other,
                Target::Yaml,
                Target::Json,
                Target::Toml,
            ] {
                let mut value = yaml(raw);
                prepare(&mut value, mode).unwrap();
                assert_eq!(value, yaml("log: {level: info}"));
            }
        }
        for raw in [
            "Log.Level: info\nlog.level: warn",
            "log: true\nlog.level: info",
            "log.level: info\nlog: true",
            "log: {level: warn, LEVEL: info}",
        ] {
            for mode in [
                Target::Load,
                Target::Other,
                Target::Yaml,
                Target::Json,
                Target::Toml,
            ] {
                assert!(prepare(&mut yaml(raw), mode).is_err(), "{raw}");
            }
        }
    }

    #[test]
    fn equivalent_keys_require_the_same_typed_values() {
        for raw in [
            "Ä: [{x: 1, y: true}]\nä: [{Y: true, X: 1}]",
            "api: {status: true}\nAPI.STATUS: true",
            "plugins: [{TYPE: sleep, type: sleep}]",
            "LOG: {buffer.enabled: true}\nlog: {buffer: {enabled: true}}",
        ] {
            for mode in [
                Target::Load,
                Target::Other,
                Target::Yaml,
                Target::Json,
                Target::Toml,
            ] {
                let mut value = yaml(raw);
                prepare(&mut value, mode).unwrap();
                assert_eq!(value.as_mapping().unwrap().len(), 1);
            }
        }
        for raw in [
            "a: [{x.y: 1}]\nA: [{x: {y: 1}}]",
            "a: [0.0]\nA: [-0.0]",
            "a.b: 0.0\nA.B: -0.0",
            "a: 1\nA: 1.0",
            "a: 1\nA: '1'",
            "a: [1, 2]\nA: [2, 1]",
            "a: {b: 1}\nA: {c: 1}",
            "a: {b: 1, B: 2}\nA: {b: 1}",
            "a: {b: 1}\nA: {b: 1, c: 2}",
        ] {
            for mode in [
                Target::Load,
                Target::Other,
                Target::Yaml,
                Target::Json,
                Target::Toml,
            ] {
                assert!(prepare(&mut yaml(raw), mode).is_err(), "{raw}");
            }
        }
    }

    #[test]
    fn empty_segments_respect_loading_and_budget_limits() {
        let mut value = yaml("log..level: info");
        assert!(prepare(&mut value, Target::Load).is_err());
        for target in [Target::Other, Target::Json, Target::Yaml, Target::Toml] {
            let mut v = yaml("a..b: x");
            assert!(visit(&mut v, target, true, 0, &mut 1).is_err());
            let mut v = yaml("a..b: x");
            visit(&mut v, target, true, 0, &mut 2).unwrap();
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
    fn ordinary_maps_do_not_need_a_path_index() {
        let mut root = yaml("a: {v: 1, nested: {k: 2}, items: [{x.y: 3}]}");
        assert!(!needs_selection(&root, 0));
        root["a"]["nested"]["x.y"] = true.into();
        assert!(needs_selection(&root, 0));
    }

    #[test]
    fn selected_values_are_unwrapped_recursively() {
        let mut root = whole_map(yaml("a: {}"));
        root["a"] = whole_map(yaml("b: {c: 1}"));
        clear_selection(&mut root);
        assert_eq!(root, yaml("a: {b: {c: 1}}"));
    }

    #[test]
    fn only_new_parents_use_the_dotted_key_budget() {
        let mut value = yaml("a.b.c: 1\na.b.d: 2\nlist: [{a.b.c: null},{}]");
        let mut remaining = 2;
        visit(&mut value, Target::Other, true, 0, &mut remaining).unwrap();
        assert_eq!(remaining, 0);
        assert_eq!(
            value,
            yaml("a: {b: {c: 1, d: 2}}\nlist: [{a.b.c: null},{}]")
        );
        let mut value = yaml("a.b: 1\nc.d: 2");
        assert!(visit(&mut value, Target::Load, true, 0, &mut 1).is_err());
        for (mode, limit) in [(Target::Load, LOAD_DEPTH - 1), (Target::Yaml, MAX_DEPTH)] {
            for n in [limit, limit + 1] {
                let mut raw = yaml(&format!("{}k: 1", "x.".repeat(n - 1)));
                assert_eq!(prepare(&mut raw, mode).is_ok(), n == limit);
            }
        }
    }
}

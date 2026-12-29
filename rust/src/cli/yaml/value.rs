//! Scalar spellings have been checked before resolution. Allow a later
//! occurrence of the same typed key (e.g. 01 and 1) to replace its value.
//! The normal serde_yaml_ng visitor rejects both before we can distinguish them.
use anyhow::{Result as Checked, ensure};
use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_saphyr::Spanned;
use serde_yaml_ng::{Mapping, Value};
use std::{
    collections::{HashMap, HashSet},
    fmt,
};

#[derive(Default)]
pub(super) struct KeyInfo {
    pub(super) duplicates: HashSet<usize>,
    pub(super) invalid: HashSet<usize>,
    pub(super) root_typed: HashSet<String>,
    pub(super) merges: HashSet<usize>,
    pub(super) merge_aliases: HashSet<usize>,
    // Keys that became strings during normalization but whose original
    // tag forces a general map in go-yaml.
    pub(super) typed: HashSet<usize>,
    pub(super) names: HashMap<usize, String>,
}

struct Entry {
    offset: usize,
    key: Value,
    value: Resolved,
}

pub(super) struct Resolved {
    offset: Option<usize>,
    value: Node,
}
enum Node {
    Scalar(Value),
    Sequence(Vec<Resolved>),
    Mapping(Vec<Entry>),
}

impl Resolved {
    pub(super) fn resolve(self, keys: &KeyInfo) -> Checked<Value> {
        let mut limit = serde_saphyr::Budget::default();
        self.convert(keys, &mut limit, true)
    }

    // Go skips decoding overridden values, including invalid explicit
    // scalar types and duplicate fields in an unused subtree.
    fn checked(self, keys: &KeyInfo) -> Checked<Node> {
        if let Some(pos) = self.offset {
            ensure!(!keys.duplicates.contains(&pos), "duplicate YAML key");
            ensure!(!keys.invalid.contains(&pos), "invalid YAML scalar");
        }
        Ok(self.value)
    }

    fn convert(
        self,
        keys: &KeyInfo,
        limit: &mut serde_saphyr::Budget,
        root: bool,
    ) -> Checked<Value> {
        match self.checked(keys)? {
            Node::Scalar(v) => Ok(v),
            Node::Sequence(seq) => seq
                .into_iter()
                .map(|v| v.convert(keys, limit, false))
                .collect::<Checked<_>>()
                .map(Value::Sequence),
            Node::Mapping(entries) => {
                // The root and maps whose own fields are strings read
                // inherited keys as written. A map with a numeric key
                // resolves inherited numbers before checking for overrides.
                let strings = root
                    || entries
                        .iter()
                        .all(|e| e.key.is_string() && !keys.typed.contains(&e.offset));
                let mut out = Destination {
                    map: Mapping::with_capacity(entries.len()),
                    strings,
                    unprotected: if root {
                        keys.root_typed.clone()
                    } else {
                        HashSet::new()
                    },
                };
                out.fill(entries, keys, limit, false)?;
                Ok(Value::Mapping(out.map))
            }
        }
    }
}

struct Destination {
    map: Mapping,
    strings: bool,
    // Go builds the override set with typed keys, even at the root
    // where the destination map itself can only hold strings.
    unprotected: HashSet<String>,
}

impl Destination {
    fn fill(
        &mut self,
        entries: Vec<Entry>,
        keys: &KeyInfo,
        limit: &mut serde_saphyr::Budget,
        inherited: bool,
    ) -> Checked<()> {
        let mut source = None;
        for Entry {
            offset,
            mut key,
            value,
        } in entries
        {
            ensure!(
                !key.is_sequence() && !key.is_mapping(),
                "expected a scalar YAML key"
            );
            ensure!(!keys.invalid.contains(&offset), "invalid YAML key");
            if keys.merges.contains(&offset) {
                ensure!(limit.max_merge_keys > 0, "too many YAML merges");
                limit.max_merge_keys -= 1;
                let value = value.checked(keys)?;
                ensure!(
                    !keys.merge_aliases.contains(&offset) || matches!(value, Node::Mapping(_)),
                    "expected a YAML merge mapping"
                );
                source = Some(value);
                continue;
            }
            if inherited {
                if self.strings {
                    if key.is_null() {
                        continue;
                    }
                    if let Some(name) = keys.names.get(&offset) {
                        // Replaying a shortened numeric literal through
                        // aliases must also account for its original bytes.
                        ensure!(
                            name.len() <= limit.max_total_scalar_bytes,
                            "YAML scalar budget exceeded"
                        );
                        limit.max_total_scalar_bytes -= name.len();
                        key = Value::from(name.as_str());
                    }
                }
                // Explicit keys and earlier merge sources take precedence.
                // Go also records the merge directive itself in the set
                // of explicit fields, so a literal inherited << is hidden.
                if key.as_str() == Some("<<")
                    || (self.map.contains_key(&key)
                        && !key.as_str().is_some_and(|k| self.unprotected.remove(k)))
                {
                    continue;
                }
            }
            if key.is_f64() && key.as_f64() == Some(0.0) {
                self.map.remove(&key);
            }
            self.map.insert(key, value.convert(keys, limit, false)?);
        }
        if let Some(merge) = source {
            match merge {
                Node::Sequence(items) => {
                    for item in items {
                        let Node::Mapping(map) = item.checked(keys)? else {
                            anyhow::bail!("expected a YAML merge mapping")
                        };
                        self.fill(map, keys, limit, true)?;
                    }
                }
                Node::Mapping(map) => self.fill(map, keys, limit, true)?,
                _ => anyhow::bail!("expected a YAML merge mapping"),
            }
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for Resolved {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let node = Spanned::<Node>::deserialize(d)?;
        let offset = node
            .defined
            .span()
            .byte_offset()
            .and_then(|n| usize::try_from(n).ok());
        Ok(Self {
            offset,
            value: node.value,
        })
    }
}

impl<'de> Deserialize<'de> for Node {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(Values)
    }
}

struct Values;

impl<'de> Visitor<'de> for Values {
    type Value = Node;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a YAML configuration value")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut entries: M) -> Result<Node, M::Error> {
        let mut map = Vec::new();
        while let Some((k, value)) = entries.next_entry::<Spanned<Value>, Resolved>()? {
            let offset = k
                .defined
                .span()
                .byte_offset()
                .and_then(|n| usize::try_from(n).ok())
                .ok_or_else(|| serde::de::Error::custom("missing YAML key position"))?;
            map.push(Entry {
                offset,
                key: k.value,
                value,
            });
        }
        Ok(Node::Mapping(map))
    }
    fn visit_seq<S: SeqAccess<'de>>(self, mut items: S) -> Result<Node, S::Error> {
        let mut seq = Vec::new();
        while let Some(v) = items.next_element()? {
            seq.push(v);
        }
        Ok(Node::Sequence(seq))
    }

    fn visit_unit<E>(self) -> Result<Node, E> {
        Ok(Node::Scalar(Value::Null))
    }
    fn visit_none<E>(self) -> Result<Node, E> {
        Ok(Node::Scalar(Value::Null))
    }
    fn visit_bool<E>(self, v: bool) -> Result<Node, E> {
        Ok(Node::Scalar(v.into()))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Node, E> {
        Ok(Node::Scalar(v.into()))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Node, E> {
        Ok(Node::Scalar(v.into()))
    }
    fn visit_f64<E>(self, v: f64) -> Result<Node, E> {
        Ok(Node::Scalar(v.into()))
    }
    fn visit_str<E>(self, v: &str) -> Result<Node, E> {
        Ok(Node::Scalar(v.into()))
    }
    fn visit_string<E>(self, v: String) -> Result<Node, E> {
        Ok(Node::Scalar(Value::String(v)))
    }
}

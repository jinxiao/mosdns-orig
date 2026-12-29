//! Scalar spellings have been checked before resolution. Allow a later
//! occurrence of the same typed key (e.g. 01 and 1) to replace its value.
//! The normal serde_yaml_ng visitor rejects both before we can distinguish them.
use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_yaml_ng::{Mapping, Value};
use std::fmt;

pub(super) struct Resolved(pub Value);

impl<'de> Deserialize<'de> for Resolved {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(Values).map(Resolved)
    }
}

struct Values;

impl<'de> Visitor<'de> for Values {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a YAML configuration value")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut entries: M) -> Result<Value, M::Error> {
        let mut map = Mapping::new();
        while let Some((key, Resolved(value))) = entries.next_entry::<Value, Resolved>()? {
            // Equal floating zeros can have different spellings when
            // Viper later stringifies the key. Go keeps the last sign.
            if key.is_f64() && key.as_f64() == Some(0.0) {
                map.remove(&key);
            }
            map.insert(key, value);
        }
        Ok(Value::Mapping(map))
    }

    fn visit_seq<S: SeqAccess<'de>>(self, mut items: S) -> Result<Value, S::Error> {
        let mut seq = Vec::new();
        while let Some(Resolved(v)) = items.next_element()? {
            seq.push(v);
        }
        Ok(Value::Sequence(seq))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
}

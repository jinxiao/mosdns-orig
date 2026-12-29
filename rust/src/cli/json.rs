//! Viper reads JSON through encoding/json. A repeated object member replaces
//! its previous value. YAML's duplicate-key rules do not apply here.
use anyhow::Result;
use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_yaml_ng::{Mapping, Value};
use std::fmt;

// Deserialize each object member by its literal name, including names
// that serde_json::Value reserves for its raw_value feature.
struct Input(Value);
struct Reader;

impl<'de> Deserialize<'de> for Input {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(Reader).map(Input)
    }
}

impl<'de> Visitor<'de> for Reader {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON configuration value")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut entries: M) -> Result<Value, M::Error> {
        let mut map = Mapping::new();
        while let Some((name, Input(value))) = entries.next_entry::<String, Input>()? {
            map.insert(name.into(), value);
        }
        Ok(Value::Mapping(map))
    }

    fn visit_seq<S: SeqAccess<'de>>(self, mut items: S) -> Result<Value, S::Error> {
        let mut seq = Vec::new();
        while let Some(Input(value)) = items.next_element()? {
            seq.push(value);
        }
        Ok(Value::Sequence(seq))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E>(self, b: bool) -> Result<Value, E> {
        Ok(b.into())
    }
    // Go decodes JSON numbers as float64. Within its exact integer
    // range keep the integer representation for typed settings.
    fn visit_i64<E>(self, n: i64) -> Result<Value, E> {
        Ok(if n.unsigned_abs() > 1 << 53 {
            (n as f64).into()
        } else {
            n.into()
        })
    }
    fn visit_u64<E>(self, n: u64) -> Result<Value, E> {
        Ok(if n > 1 << 53 {
            (n as f64).into()
        } else {
            n.into()
        })
    }
    fn visit_f64<E>(self, n: f64) -> Result<Value, E> {
        Ok(n.into())
    }
    fn visit_str<E>(self, text: &str) -> Result<Value, E> {
        Ok(text.into())
    }
}

pub(super) fn read(mut data: Vec<u8>) -> Result<Value> {
    let document = match serde_json::from_slice::<Input>(&data) {
        Ok(document) => document,
        Err(e) => {
            if !repair_unicode(&mut data) {
                return Err(e.into());
            }
            // Leave JSON structure and every other escape to serde_json.
            serde_json::from_slice(&data)?
        }
    };
    Ok(document.0)
}

fn escape_unit(bytes: &[u8]) -> Option<u16> {
    let hex = bytes.strip_prefix(b"\\u")?.get(..4)?;
    if !hex.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    u16::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()
}

// Go substitutes one replacement character per malformed byte or lone
// surrogate. Preserve valid UTF-16 pairs and escaped literal backslashes.
// Substitutions never insert delimiters or turn a bad escape into a valid one.
fn repair_unicode(data: &mut Vec<u8>) -> bool {
    let mut changed = false;
    let mut i = 0;
    while i < data.len() {
        if data[i] != b'\\' {
            i += 1;
            continue;
        }
        let Some(unit) = escape_unit(&data[i..]) else {
            i += 2;
            continue;
        };
        i += 6;
        if (0xd800..=0xdbff).contains(&unit)
            && matches!(escape_unit(&data[i..]), Some(0xdc00..=0xdfff))
        {
            i += 6;
        } else if (0xd800..=0xdfff).contains(&unit) {
            data[i - 4..i].copy_from_slice(b"fffd");
            changed = true;
        }
    }
    if std::str::from_utf8(data).is_err() {
        let mut text = String::with_capacity(data.len());
        for chunk in data.utf8_chunks() {
            text.push_str(chunk.valid());
            text.extend(std::iter::repeat_n(
                char::REPLACEMENT_CHARACTER,
                chunk.invalid().len(),
            ));
        }
        *data = text.into_bytes();
        changed = true;
    }
    changed
}

// encoding/json uses the shortest round-tripping digits, with fixed-point
// notation for 1e-6 <= |x| < 1e21. Ryū uses different cutoffs, so shift
// its decimal point without rounding the significand a second time.
// TOML uses fixed-point notation at every exponent.
pub(super) fn decimal(value: f64, fixed_only: bool) -> String {
    let mut buffer = ryu::Buffer::new();
    let text = buffer.format_finite(value);
    let Some((mantissa, exp)) = text.split_once('e') else {
        return text.strip_suffix(".0").unwrap_or(text).to_owned();
    };
    let exponent: i32 = exp.parse().expect("Ryū exponent");
    if !fixed_only && !(-6..21).contains(&exponent) {
        return format!("{mantissa}e{exponent:+}");
    }
    let digits = mantissa.trim_start_matches('-').replace('.', "");
    let mut fixed = String::new();
    if value.is_sign_negative() {
        fixed.push('-');
    }
    if exponent < 0 {
        fixed.push_str("0.");
        fixed.extend(std::iter::repeat_n('0', (-exponent - 1) as usize));
        fixed.push_str(&digits);
    } else {
        let point = exponent as usize + 1;
        if point < digits.len() {
            fixed.push_str(&digits[..point]);
            fixed.push('.');
            fixed.push_str(&digits[point..]);
        } else {
            fixed.push_str(&digits);
            fixed.extend(std::iter::repeat_n('0', point - digits.len()));
        }
    }
    fixed
}

struct Output<'a>(&'a Value);

impl serde::Serialize for Output<'_> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::Error;
        match self.0 {
            Value::Mapping(map) => {
                let mut sorted = Vec::with_capacity(map.len());
                for (key, value) in map {
                    sorted.push((
                        key.as_str()
                            .ok_or_else(|| S::Error::custom("non-string key"))?,
                        Output(value),
                    ));
                }
                sorted.sort_unstable_by_key(|(name, _)| *name);
                s.collect_map(sorted)
            }
            Value::Sequence(seq) => s.collect_seq(seq.iter().map(Output)),
            Value::Number(n) if n.is_f64() => {
                let f = n
                    .as_f64()
                    .filter(|v| v.is_finite())
                    .ok_or_else(|| S::Error::custom("non-finite JSON number"))?;
                // Only pass a generated, finite number through RawValue.
                let token = serde_json::value::RawValue::from_string(decimal(f, false))
                    .map_err(S::Error::custom)?;
                token.serialize(s)
            }
            v => v.serialize(s),
        }
    }
}

pub(super) fn write(value: &Value) -> Result<String> {
    let text = serde_json::to_string_pretty(&Output(value))?;
    // Every occurrence is inside a JSON string. Literal backslash
    // escapes in the input have already been escaped by the serializer.
    let mut out = String::new();
    let mut start = 0;
    for (pos, ch) in text.match_indices(['<', '>', '&', '\u{2028}', '\u{2029}']) {
        out.push_str(&text[start..pos]);
        out.push_str(match ch {
            "<" => "\\u003c",
            ">" => "\\u003e",
            "&" => "\\u0026",
            "\u{2028}" => "\\u2028",
            _ => "\\u2029",
        });
        start = pos + ch.len();
    }
    if start == 0 {
        return Ok(text);
    }
    out.push_str(&text[start..]);
    Ok(out)
}

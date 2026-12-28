//! Apply mapstructure's weak scalar and singleton-list conversions before
//! serde checks field names, required fields and each destination's bounds.
//! Only config loading uses this pass. Config conversion preserves raw values.
use super::{Config, Value, from_value};
use anyhow::{Context, Result, ensure};

pub(super) fn decode(mut raw: Value) -> Result<Config> {
    normalize("", &mut raw, 0)?;
    Ok(from_value(raw)?)
}

fn singleton(value: &mut Value) {
    if !value.is_sequence() {
        *value = if value.is_null() || value.as_mapping().is_some_and(|m| m.is_empty()) {
            Value::Sequence(vec![])
        } else {
            Value::Sequence(vec![std::mem::take(value)])
        };
    }
}

fn coerce(field: &str, value: &mut Value) -> Result<()> {
    match field {
        "matches" | "dial_addr" if value.is_null() => {}
        "args" | "health_check" | "log" | "api" | "buffer" | "rotation" | "sampling"
            if value.is_null() =>
        {
            *value = super::default_args()
        }

        "plugins" | "upstreams" | "geoip" | "geosite" | "entries" | "exps" | "ips" | "sets"
        | "files" | "tags" | "rules" | "matches" | "dial_addr" => singleton(value),
        "production"
        | "enabled"
        | "compress"
        | "status"
        | "status_details"
        | "auto_reload"
        | "manual_reload"
        | "forward"
        | "send"
        | "enable_pipeline"
        | "enable_http3"
        | "insecure_skip_verify"
        | "handle_ptr"
        | "always_standby" => match value {
            Value::String(s) => {
                *value = Value::Bool(match s.as_str() {
                    "true" | "True" | "TRUE" | "t" | "T" | "1" => true,
                    "false" | "False" | "FALSE" | "f" | "F" | "0" | "" => false,
                    _ => anyhow::bail!("invalid boolean for {field}"),
                })
            }
            Value::Null if !matches!(field, "status" | "production" | "enabled") => {
                *value = Value::Bool(false)
            }
            Value::Number(n) => *value = Value::Bool(n.as_f64() != Some(0.0)),
            _ => {}
        },
        "size" | "max_size" | "max_backups" | "max_age" | "initial" | "thereafter" | "duration"
        | "threshold" | "ttl" | "mask4" | "mask6" | "burst" | "reload_interval"
        | "nxdomain_ttl" | "servfail_ttl" | "lazy_cache_ttl" | "dump_interval" | "timeout_ms"
        | "idle_timeout" | "retries" | "concurrent" | "max_conns" | "bootstrap_version"
        | "so_mark" | "failure_threshold" | "interval_ms" | "max_concurrent" | "qps" => match value
        {
            Value::String(s) if field == "qps" => {
                *value = Value::from(qps(s)?);
            }
            Value::String(s) => {
                ensure!(
                    field != "duration" || !s.starts_with(['+', '-']),
                    "invalid unsigned duration"
                );
                *value = integer(s).with_context(|| format!("invalid integer for {field}"))?
            }
            Value::Null if !matches!(field, "nxdomain_ttl" | "servfail_ttl" | "idle_timeout") => {
                *value = 0.into()
            }
            Value::Bool(b) => *value = Value::from(u8::from(*b)),
            Value::Number(n) if field != "qps" && n.is_f64() => {
                let f = n.as_f64().unwrap();
                ensure!(
                    f >= i64::MIN as f64 && f < -(i64::MIN as f64),
                    "invalid integer for {field}"
                );
                *value = Value::from(f as i64);
            }
            _ => {}
        },
        // The logger interprets a bare number as nanoseconds.
        "flush_interval" => {}
        _ => match value {
            Value::Number(n) => {
                *value = Value::String(
                    n.as_f64()
                        .filter(|_| n.is_f64())
                        .map_or_else(|| n.to_string(), |f| f.to_string()),
                )
            }
            Value::Bool(b) => *value = Value::String(u8::from(*b).to_string()),
            _ => {}
        },
    }
    Ok(())
}

fn normalize(field: &str, value: &mut Value, depth: usize) -> Result<()> {
    ensure!(depth < 32, "configuration nesting too deep");
    coerce(field, value)?;
    match value {
        Value::Mapping(map) => {
            let mut fields = serde_yaml_ng::Mapping::with_capacity(map.len());
            for (key, item) in std::mem::take(map) {
                let key = key
                    .as_str()
                    .context("expected a configuration key")?
                    .to_ascii_lowercase();
                ensure!(
                    fields.insert(key.into(), item).is_none(),
                    "duplicate configuration key"
                );
            }
            // Let serde supply struct-specific defaults for null. In
            // particular, sampling defaults to enabled, health checks do not.
            if matches!(field, "health_check" | "sampling" | "rotation" | "buffer")
                && fields.get("enabled").is_some_and(Value::is_null)
            {
                fields.remove("enabled");
            }
            if fields.contains_key("addr") && fields.get("idle_timeout").is_some_and(Value::is_null)
            {
                fields.remove("idle_timeout");
            }
            if fields.get("type").and_then(Value::as_str) == Some("sequence")
                && let Some(args) = fields.get_mut("args")
            {
                singleton(args);
            }
            for (k, v) in &mut fields {
                normalize(k.as_str().unwrap(), v, depth + 1)?;
            }
            *map = fields;
        }
        Value::Sequence(items) => {
            for v in items {
                normalize("", v, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

// Go accepts underscores between digits and immediately after the 0x prefix.
fn qps(text: &str) -> Result<f64> {
    if text.is_empty() {
        return Ok(0.0);
    }
    let unsigned = text.strip_prefix(['-', '+']).unwrap_or(text);
    let hex = unsigned.starts_with("0x") || unsigned.starts_with("0X");
    let exponent = if hex {
        unsigned.find(['p', 'P']).unwrap_or(unsigned.len())
    } else {
        0
    };
    let bytes = unsigned.as_bytes();
    for (i, _) in unsigned.match_indices('_') {
        let digit = |c: u8| {
            if i < exponent {
                c.is_ascii_hexdigit()
            } else {
                c.is_ascii_digit()
            }
        };
        ensure!(
            i > 0
                && i + 1 < bytes.len()
                && (digit(bytes[i - 1]) || (hex && i == 2))
                && digit(bytes[i + 1]),
            "invalid qps separator"
        );
    }
    let clean = text.replace('_', "");
    if hex {
        Ok(hexf_parse::parse_hexf64(&clean, false)?)
    } else {
        Ok(clean.parse()?)
    }
}

// strconv.ParseInt with base 0 recognizes signed hex, octal and binary.
fn integer(text: &str) -> Option<Value> {
    if text.is_empty() {
        return Some(0.into());
    }
    let digits = text.strip_prefix(['-', '+']).unwrap_or(text);
    let (radix, digits) = match digits.as_bytes() {
        [b'0', b'x' | b'X', ..] => (16, &digits[2..]),
        [b'0', b'o' | b'O', ..] => (8, &digits[2..]),
        [b'0', b'b' | b'B', ..] => (2, &digits[2..]),
        [b'0', ..] => (8, digits),
        _ => (10, digits),
    };
    if digits.starts_with(['+', '-'])
        || digits.ends_with('_')
        || digits.contains("__")
        || (radix == 10 && digits.starts_with('_'))
    {
        return None;
    }
    let clean = digits.replace('_', "");
    if clean.starts_with(['+', '-']) {
        return None;
    }
    let number = i128::from_str_radix(&clean, radix).ok()?;
    if text.starts_with('-') {
        Some(i64::try_from(-number).ok()?.into())
    } else {
        Some(u64::try_from(number).ok()?.into())
    }
}

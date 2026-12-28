//! Apply mapstructure's weak scalar and singleton-list conversions before
//! serde checks field names, required fields and each destination's bounds.
//! Only config loading uses this pass. Config conversion skips weak typing.
use super::{Config, Value, from_value};
use anyhow::{Context, Result, ensure};

pub(super) fn decode(mut raw: Value) -> Result<Config> {
    crate::cli::settings::prepare(&mut raw, crate::cli::settings::Target::Load, false)?;
    normalize("", &mut raw, 0, false)?;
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
        // Only default string fields. Keep null on optional destinations
        // distinct from an explicitly supplied empty string.
        "tag" | "socks5" | "bind_to_device" | "bootstrap" | "strategy" | "domain" | "dump_file"
        | "listen" | "http" | "level" | "format" | "file"
            if value.is_null() =>
        {
            *value = Value::String(String::new())
        }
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
                *value = Value::Bool(if s.is_empty() {
                    false
                } else {
                    crate::scalar::boolean(s)
                        .with_context(|| format!("invalid boolean for {field}"))?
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
        "flush_interval" => {
            if let Value::Bool(b) = value {
                *value = Value::from(u8::from(*b));
            }
        }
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
    // mapstructure converts numeric inputs to uint before the sleep
    // plugin multiplies by time.Millisecond. Signed strings fail above.
    if field == "duration"
        && let Some(n) = value.as_i64().filter(|&n| n < 0)
    {
        *value = Value::from(n as u64);
    }
    Ok(())
}

fn normalize(field: &str, value: &mut Value, depth: usize, in_list: bool) -> Result<()> {
    ensure!(
        depth < crate::cli::settings::LOAD_DEPTH,
        "configuration nesting too deep"
    );
    coerce(field, value)?;
    match value {
        Value::Mapping(fields) => {
            if in_list {
                crate::cli::settings::lowercase(fields)?;
            }
            if depth == 0 && fields.get("include").is_some_and(Value::is_null) {
                fields.remove("include");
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
            for (k, v) in fields {
                normalize(
                    k.as_str().context("expected a configuration key")?,
                    v,
                    depth + 1,
                    in_list,
                )?;
            }
        }
        Value::Sequence(items) => {
            for v in items {
                normalize("", v, depth + 1, true)?;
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
    parse_float(text)
}

pub(super) fn parse_float(text: &str) -> Result<f64> {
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
            "invalid numeric separator"
        );
    }
    let clean = text.replace('_', "");
    if hex {
        hex_float(&clean).context("invalid hexadecimal float")
    } else {
        let value = clean.parse::<f64>()?;
        // Rust rounds decimal overflow to infinity and accepts signed
        // NaN. strconv reports a parse error in both cases.
        ensure!(
            value.is_finite()
                || text.eq_ignore_ascii_case("nan")
                || unsigned.eq_ignore_ascii_case("inf")
                || unsigned.eq_ignore_ascii_case("infinity"),
            "invalid floating-point number"
        );
        Ok(value)
    }
}

// Keep 16 significant hex digits and a sticky bit. Round exactly once,
// including when the leading bit is below the normal exponent range.
fn hex_float(text: &str) -> Option<f64> {
    let sign = u64::from(text.starts_with('-')) << 63;
    let unsigned = text.strip_prefix(['-', '+']).unwrap_or(text);
    let hex = unsigned
        .strip_prefix("0x")
        .or_else(|| unsigned.strip_prefix("0X"))?;
    let (number, power) = hex.split_once(['p', 'P'])?;
    let digits = power.strip_prefix(['-', '+']).unwrap_or(power);
    if digits.is_empty() || number.is_empty() || number == "." {
        return None;
    }
    let mut exp = 0i64;
    for ch in digits.chars() {
        let digit = i64::from(ch.to_digit(10)?);
        // Match strconv's limit on excessively long exponents.
        if exp < 10000 {
            exp = exp * 10 + digit;
        }
    }
    if power.starts_with('-') {
        exp = -exp;
    }
    let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
    exp -= 4 * fraction.len() as i64;
    let mut mantissa = 0u64;
    for ch in whole.chars().chain(fraction.chars()) {
        let digit = u64::from(ch.to_digit(16)?);
        if mantissa < 1 << 60 {
            mantissa = (mantissa << 4) | digit;
        } else {
            mantissa |= u64::from(digit != 0);
            exp += 4;
        }
    }
    let zeros = mantissa.leading_zeros();
    exp += 63 - i64::from(zeros);
    if mantissa == 0 || exp < -1075 {
        return Some(f64::from_bits(sign));
    }
    if exp > 1023 {
        return None;
    }
    let normalized = u128::from(mantissa << zeros);
    let shift = 11 + (-1022 - exp).max(0);
    let keep = (normalized >> shift) as u64;
    let remainder = normalized & ((1 << shift) - 1);
    let half = 1 << (shift - 1);
    let round = remainder > half || (remainder == half && keep & 1 == 1);
    // The implicit leading one contributes one to the biased exponent.
    let bits = (((exp + 1022).max(0) as u64) << 52) + keep + u64::from(round);
    let value = f64::from_bits(sign | bits);
    value.is_finite().then_some(value)
}

fn integer(text: &str) -> Option<Value> {
    if text.is_empty() {
        return Some(0.into());
    }
    let number = crate::scalar::integer(text)?;
    if text.starts_with('-') {
        Some(i64::try_from(number).ok()?.into())
    } else {
        Some(u64::try_from(number).ok()?.into())
    }
}

#[cfg(test)]
mod tests {
    use super::{Value, decode, qps};

    #[test]
    fn list_keys_are_folded_before_coercion() {
        let yaml = |s| serde_yaml_ng::from_str::<Value>(s).unwrap();
        let raw = yaml("PLUGINS: [{Type: sequence, Args: {Exec: 'reject 3'}}]");
        let config = decode(raw).unwrap();
        assert_eq!(config.plugins[0].args, yaml("[{exec: 'reject 3'}]"));
        let raw = yaml("Plugins: [{Type: forward, Args: {Health_Check: {Enabled: null}}}]");
        assert_eq!(
            decode(raw).unwrap().plugins[0].args,
            yaml("{health_check: {}}")
        );
        let collision = yaml("plugins: [{Type: sequence, Args: [{Exec: a, exec: b}]}]");
        assert!(
            decode(collision)
                .err()
                .unwrap()
                .to_string()
                .contains("duplicate configuration key")
        );
        let mut deep = Value::Null;
        for _ in 0..crate::cli::settings::LOAD_DEPTH {
            deep = Value::Sequence(vec![deep]);
        }
        assert!(
            decode(deep)
                .err()
                .unwrap()
                .to_string()
                .contains("nesting too deep")
        );
    }

    #[test]
    fn rounded_hex_rates() {
        for (s, expected) in [
            ("+0X_1.00000000000008P+0", 1.0_f64),
            ("0x1.00000000000008000000001p0", 1.0 + f64::EPSILON),
            ("-0x1.00000000000018p0", -1.0 - 2.0 * f64::EPSILON),
            ("0x1.fffffffffffff8p-1", 1.0),
            ("0x1.fffffffffffff7p1023", f64::MAX),
            ("0x.fffffffffffff8p-1022", f64::MIN_POSITIVE),
            ("0x1.8p-1074", f64::from_bits(2)),
            ("0x1.0000000000000001p-1075", f64::from_bits(1)),
            ("0x1p-1075", 0.0),
            ("-0x1p-9999999999999999", -0.0),
        ] {
            assert_eq!(qps(s).unwrap().to_bits(), expected.to_bits(), "{s}");
        }
        for s in [
            "0x1.fffffffffffff8p1023",
            "0x1p99999999999999999",
            "0x.p0",
            "0x1.2.3p0",
            "0x1p+",
            "0x_1p_0",
            "0x1p0z",
            "0x1p",
            "0x1",
        ] {
            assert!(qps(s).is_err(), "{s}");
        }
    }
}

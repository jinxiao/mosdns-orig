//! Apply mapstructure's weak scalar and singleton-list conversions before
//! serde checks field names, required fields and each destination's bounds.
//! Only config loading uses this pass. Config conversion skips weak typing.
use super::{Config, Value, from_value};
use anyhow::{Context, Result, ensure};

pub(super) fn decode(mut raw: Value) -> Result<Config> {
    // A separate dotted map can be absent from the settings rebuilt
    // under an explicitly selected sampling map, but still satisfy IsSet.
    let dotted_enabled = raw.as_mapping().is_some_and(|map| {
        map.iter().any(|(k, v)| {
            v.is_mapping()
                && k.as_str().is_some_and(|key| {
                    key.contains('.') && crate::case::lower(key) == "log.sampling.enabled"
                })
        })
    });
    crate::cli::settings::prepare(&mut raw, crate::cli::settings::Target::Load)?;
    // Viper's IsSet sees a map even when none of its leaves survive
    // Unmarshal. coremain uses these two presence checks for log defaults.
    let production = raw["log"]["production"].is_mapping();
    let enabled = dotted_enabled || raw["log"]["sampling"]["enabled"].is_mapping();
    retain_settings(&mut raw, false);
    if production && raw["log"]["production"].is_null() {
        raw["log"]["production"] = false.into();
    }
    if enabled && raw["log"]["sampling"].is_mapping() && raw["log"]["sampling"]["enabled"].is_null()
    {
        raw["log"]["sampling"]["enabled"] = false.into();
    }
    normalize("", &mut raw, 0, false)?;
    Ok(from_value(raw)?)
}

// Rebuild the settings tree from non-null leaves. A plugin list is a
// leaf, so unknown fields inside its records still reach the decoder.
fn retain_settings(value: &mut Value, whole: bool) -> bool {
    match value {
        Value::Tagged(t) if t.tag == crate::cli::settings::WHOLE_MAP => {
            *value = std::mem::take(&mut t.value);
            // Nested dotted keys may have selected another complete map.
            // Strip its marker too before weak typing walks these fields.
            retain_settings(value, true)
        }
        Value::Mapping(map) => {
            map.retain(|_, child| retain_settings(child, whole));
            whole || !map.is_empty()
        }
        Value::Null => whole,
        _ => true,
    }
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

// mapstructure converts float64 through the destination's signedness.
// On amd64 the Go compiler uses CVTTSD2SQ, which produces the signed
// minimum on overflow. For uint64 it subtracts 2^63 and sets the high
// bit in the upper half of the range. Arm64 uses saturating conversions.
fn float_integer(field: &str, f: f64) -> Result<Value> {
    let unsigned = matches!(field, "duration" | "session_ttl_hours");
    if !f.is_finite() {
        // Both amd64 conversion paths yield the same bits for NaN and
        // either infinity. Keep integer strings on the strict parser.
        ensure!(cfg!(target_arch = "x86_64"), "invalid integer for {field}");
        return Ok(if unsigned {
            (1_u64 << 63).into()
        } else {
            i64::MIN.into()
        });
    }
    let upper = -(i64::MIN as f64);
    if unsigned && (f >= upper || cfg!(target_arch = "aarch64")) {
        let n = if cfg!(target_arch = "x86_64") && f >= u64::MAX as f64 {
            1_u64 << 63
        } else {
            f as u64
        };
        Ok(n.into())
    } else if cfg!(target_arch = "x86_64") && f >= upper {
        Ok(i64::MIN.into())
    } else {
        Ok((f as i64).into())
    }
}

fn coerce(field: &str, value: &mut Value) -> Result<()> {
    match field {
        "matches" | "dial_addr" if value.is_null() => {}
        // Only default string fields. Keep null on optional destinations
        // distinct from an explicitly supplied empty string.
        "tag" | "socks5" | "bind_to_device" | "bootstrap" | "strategy" | "domain" | "dump_file"
        | "listen" | "http" | "level" | "format" | "file" | "token" | "name"
            if value.is_null() =>
        {
            *value = Value::String(String::new())
        }
        "args" | "health_check" | "log" | "api" | "auth" | "buffer" | "rotation" | "sampling"
            if value.is_null() =>
        {
            *value = super::default_args()
        }

        "plugins" | "upstreams" | "geoip" | "geosite" | "entries" | "exps" | "ips" | "sets"
        | "files" | "tags" | "rules" | "matches" | "dial_addr" | "tokens" => singleton(value),
        "production"
        | "enabled"
        | "compress"
        | "status"
        | "status_details"
        | "protect_metrics"
        | "protect_plugins"
        | "protect_status"
        | "auto_reload"
        | "manual_reload"
        | "forward"
        | "send"
        | "enable_pipeline"
        | "enable_http3"
        | "insecure_skip_verify"
        | "handle_ptr"
        | "always_standby"
        | "flatten" => match value {
            Value::String(s) => {
                *value = Value::Bool(if s.is_empty() {
                    false
                } else {
                    crate::scalar::boolean(s)
                        .with_context(|| format!("invalid boolean for {field}"))?
                })
            }
            Value::Null
                if !matches!(
                    field,
                    "status"
                        | "production"
                        | "enabled"
                        | "protect_metrics"
                        | "protect_plugins"
                        | "protect_status"
                ) =>
            {
                *value = Value::Bool(false)
            }
            Value::Number(n) => *value = Value::Bool(n.as_f64() != Some(0.0)),
            _ => {}
        },
        "size" | "max_size" | "max_backups" | "max_age" | "initial" | "thereafter" | "duration"
        | "session_ttl_hours" | "threshold" | "ttl" | "mask4" | "mask6" | "burst"
        | "reload_interval" | "nxdomain_ttl" | "servfail_ttl" | "lazy_cache_ttl"
        | "prefetch_threshold" | "prefetch_window" | "prefetch_ratio" | "dump_interval"
        | "timeout_ms" | "idle_timeout" | "retries" | "concurrent" | "max_conns"
        | "bootstrap_version" | "so_mark" | "failure_threshold" | "interval_ms"
        | "max_concurrent" | "max_depth" | "qps" => match value {
            Value::String(s) if matches!(field, "qps" | "prefetch_ratio") => {
                *value = Value::from(qps(s)?);
            }
            Value::String(s) => {
                ensure!(
                    !matches!(field, "duration" | "session_ttl_hours")
                        || !s.starts_with(['+', '-']),
                    "invalid unsigned {field}"
                );
                *value = integer(s).with_context(|| format!("invalid integer for {field}"))?
            }
            Value::Null
                if !matches!(
                    field,
                    "nxdomain_ttl" | "servfail_ttl" | "idle_timeout" | "max_depth"
                ) =>
            {
                *value = 0.into()
            }
            Value::Bool(b) => *value = Value::from(u8::from(*b)),
            Value::Number(n) if !matches!(field, "qps" | "prefetch_ratio") && n.is_f64() => {
                *value = float_integer(field, n.as_f64().unwrap())?;
            }
            // YAML can supply the upper half of uint64 as a number. Go
            // converts it directly to int64, unlike a quoted decimal
            // which must pass ParseInt. Keep sleep's uint and QPS intact.
            Value::Number(n)
                if !matches!(
                    field,
                    "duration" | "session_ttl_hours" | "qps" | "prefetch_ratio"
                ) =>
            {
                if let Some(bits) = n.as_u64().filter(|&v| v > i64::MAX as u64) {
                    *value = Value::from(bits as i64);
                }
            }
            _ => {}
        },
        // The logger interprets a bare number as nanoseconds.
        "flush_interval" => match value {
            Value::Bool(b) => *value = Value::from(u8::from(*b)),
            Value::Number(n) if n.is_f64() => *value = float_integer(field, n.as_f64().unwrap())?,
            _ => {}
        },
        _ => match value {
            Value::Number(n) => {
                *value = Value::String(
                    n.as_f64()
                        .filter(|_| n.is_f64())
                        .map_or_else(|| n.to_string(), |f| crate::scalar::decimal(f, true)),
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
            // Viper's string-to-slice hook turns an empty scalar into
            // an empty list for the top-level plugins field.
            if depth == 0 && fields.get("plugins").and_then(Value::as_str) == Some("") {
                fields.remove("plugins");
            }
            // Let serde supply struct-specific defaults for null. In
            // particular, sampling defaults to enabled, health checks do not.
            if matches!(
                field,
                "health_check" | "sampling" | "rotation" | "buffer" | "auth"
            ) && fields.get("enabled").is_some_and(Value::is_null)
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
    let (hex, clean) = crate::scalar::float_literal(text).context("invalid numeric separator")?;
    if hex {
        let bits =
            crate::scalar::hex_bits::<52, 11>(&clean).context("invalid hexadecimal float")?;
        let value = f64::from_bits(bits);
        ensure!(value.is_finite(), "invalid hexadecimal float");
        Ok(value)
    } else {
        let unsigned = text.strip_prefix(['-', '+']).unwrap_or(text);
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
    fn float_integer_limits() {
        let high = 1_u64 << 63;
        for n in [high, high + 2048, u64::MAX - 2047] {
            let mut duration = Value::from(n as f64);
            super::coerce("duration", &mut duration).unwrap();
            assert_eq!(duration.as_u64(), Some(n));
        }
        if cfg!(target_arch = "x86_64") {
            assert_eq!(
                super::float_integer("duration", u64::MAX as f64)
                    .unwrap()
                    .as_u64(),
                Some(high)
            );
            assert_eq!(
                super::float_integer("idle_timeout", high as f64)
                    .unwrap()
                    .as_i64(),
                Some(i64::MIN)
            );
        }
        for f in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let duration = super::float_integer("duration", f);
            let signed = super::float_integer("ttl", f);
            if cfg!(target_arch = "x86_64") {
                assert_eq!(duration.unwrap().as_u64(), Some(high));
                assert_eq!(signed.unwrap().as_i64(), Some(i64::MIN));
            } else {
                assert!(duration.is_err() && signed.is_err());
            }
            let mut quoted = Value::String(f.to_string());
            assert!(super::coerce("duration", &mut quoted).is_err());
        }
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

    #[test]
    fn api_auth_fields_decode_with_weak_typing() {
        let yaml = |s| serde_yaml_ng::from_str::<Value>(s).unwrap();
        let cfg = decode(yaml(
            r#"
api:
  http: "127.0.0.1:9091"
  status: true
  status_details: true
  auth:
    enabled: true
    file: "/etc/mosdns/mosdns-auth.json"
    session_ttl_hours: 168
    protect_status: true
    protect_plugins: true
    protect_metrics: false
    tokens:
      - name: "grafana-readonly"
        token: "secret-reader"
        scope: read
      - name: "ops-admin"
        token: "secret-admin"
        scope: admin
"#,
        ))
        .unwrap();
        let auth = cfg.api.auth_config().expect("auth should be enabled");
        assert!(auth.enabled);
        assert_eq!(auth.file, "/etc/mosdns/mosdns-auth.json");
        assert_eq!(auth.session_ttl_hours, 168);
        assert_eq!(auth.protect_status, Some(true));
        assert_eq!(auth.protect_plugins, Some(true));
        assert_eq!(auth.protect_metrics, Some(false));
        assert_eq!(auth.tokens.len(), 2);
        assert_eq!(auth.tokens[0].name, "grafana-readonly");
        assert_eq!(auth.tokens[0].scope, crate::auth::Scope::Read);
        assert_eq!(auth.tokens[1].name, "ops-admin");
        assert_eq!(auth.tokens[1].scope, crate::auth::Scope::Admin);

        // Weak-typed scalars, singleton tokens map, and null optional booleans.
        let weak = decode(yaml(
            r#"
api:
  http: "127.0.0.1:9091"
  auth:
    enabled: "true"
    session_ttl_hours: "24"
    protect_status: 1
    protect_plugins: "false"
    protect_metrics: null
    tokens:
      name: "single"
      token: "single-secret"
"#,
        ))
        .unwrap();
        let auth = weak.api.auth_config().expect("weak auth should be enabled");
        assert!(auth.enabled);
        assert_eq!(auth.session_ttl_hours, 24);
        assert_eq!(auth.protect_status, Some(true));
        assert_eq!(auth.protect_plugins, Some(false));
        assert_eq!(auth.protect_metrics, None);
        assert_eq!(auth.tokens.len(), 1);
        assert_eq!(auth.tokens[0].name, "single");
        assert_eq!(auth.tokens[0].scope, crate::auth::Scope::Admin);

        // Empty/null auth map remains valid and disabled.
        let empty = decode(yaml("api:\n  http: '127.0.0.1:9091'\n  auth: null\n")).unwrap();
        assert!(empty.api.auth_config().is_none());

        // Negative session_ttl_hours (integer or quoted) must be rejected.
        assert!(
            decode(yaml(
                "api:\n  auth:\n    enabled: true\n    session_ttl_hours: -1\n"
            ))
            .is_err()
        );
        assert!(
            decode(yaml(
                "api:\n  auth:\n    enabled: true\n    session_ttl_hours: '-1'\n"
            ))
            .is_err()
        );
    }
}

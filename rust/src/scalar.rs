//! Shared strconv syntax. Configuration loading separately permits empty strings.
pub fn boolean(text: &str) -> Option<bool> {
    match text {
        "true" | "True" | "TRUE" | "t" | "T" | "1" => Some(true),
        "false" | "False" | "FALSE" | "f" | "F" | "0" => Some(false),
        _ => None,
    }
}

// strconv.ParseInt with base 0 recognizes signed hex, octal and binary.
// Keep the magnitude wide enough for both u64 config fields and signed CLI flags.
pub fn integer(text: &str) -> Option<i128> {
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
    let normalized;
    let clean = if digits.contains('_') {
        normalized = digits.replace('_', "");
        normalized.as_str()
    } else {
        digits
    };
    if clean.starts_with(['+', '-']) {
        return None;
    }
    let number = i128::from_str_radix(clean, radix).ok()?;
    Some(if text.starts_with('-') {
        -number
    } else {
        number
    })
}

// Go's default %v for float64 uses shortest, round-to-even digits and
// switches to scientific notation outside decimal exponents -4..=5.
// Reuse Ryū's digits rather than rounding the mantissa a second time.
pub fn float(out: &mut String, value: f64) {
    use std::fmt::Write;
    if value.is_nan() {
        out.push_str("NaN");
        return;
    }
    if value.is_sign_negative() {
        out.push('-');
    }
    if value.is_infinite() {
        out.push_str(if value.is_sign_negative() {
            "Inf"
        } else {
            "+Inf"
        });
        return;
    }
    let mut buffer = ryu::Buffer::new();
    let text = buffer.format_finite(value.abs());
    let text = text.strip_suffix(".0").unwrap_or(text);
    if let Some((digits, exp)) = text.split_once('e') {
        out.push_str(digits);
        out.push('e');
        let sign = if exp.starts_with('-') { '-' } else { '+' };
        out.push(sign);
        let exp = exp.trim_start_matches(['-', '+']);
        if exp.len() == 1 {
            out.push('0');
        }
        out.push_str(exp);
    } else if let Some(digits) = text.strip_prefix("0.0000") {
        // Ryū uses fixed-point notation down to 1e-5.
        out.push_str(&digits[..1]);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push_str("e-05");
    } else if value.abs() >= 1e6 {
        let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
        let rest = whole[1..].trim_end_matches('0');
        out.push_str(&whole[..1]);
        if !fraction.is_empty() {
            out.push('.');
            out.push_str(&whole[1..]);
            out.push_str(fraction);
        } else if !rest.is_empty() {
            out.push('.');
            out.push_str(rest);
        }
        write!(out, "e+{:02}", whole.len() - 1).unwrap();
    } else {
        out.push_str(text);
    }
}

// encoding/json uses the shortest round-tripping digits, with fixed-point
// notation for 1e-6 <= |x| < 1e21. Ryū uses different cutoffs, so shift
// its decimal point without rounding the significand a second time.
// TOML and weak string conversions use fixed-point at every exponent.
pub fn decimal(value: f64, fixed_only: bool) -> String {
    if value.is_nan() {
        return "NaN".to_owned();
    }
    if value.is_infinite() {
        return if value.is_sign_negative() {
            "-Inf"
        } else {
            "+Inf"
        }
        .to_owned();
    }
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

// Validate digit separators before stripping them. Plain decimal Accept
// weights need no allocation.
pub fn float_literal(text: &str) -> Option<(bool, std::borrow::Cow<'_, str>)> {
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
        if !(i > 0
            && i + 1 < bytes.len()
            && (digit(bytes[i - 1]) || (hex && i == 2))
            && digit(bytes[i + 1]))
        {
            return None;
        }
    }
    let clean = if text.contains('_') {
        text.replace('_', "").into()
    } else {
        text.into()
    };
    Some((hex, clean))
}

// goautoneg keeps the parsed value when ParseFloat(s, 32) returns a
// range error. A syntax error, including a signed NaN, yields zero.
pub fn float32(text: &str) -> Option<f32> {
    let (hex, clean) = float_literal(text)?;
    if hex {
        return Some(f32::from_bits(hex_bits::<23, 8>(&clean)? as u32));
    }
    let value = clean.parse::<f32>().ok()?;
    (!value.is_nan() || text.eq_ignore_ascii_case("nan")).then_some(value)
}

// Keep 16 significant hex digits and a sticky bit. Round exactly once,
// including when the leading bit is below the normal exponent range.
// M is the explicit mantissa width, E is the exponent width. Return
// infinity on range overflow so callers can apply their own error policy.
pub fn hex_bits<const M: u32, const E: u32>(text: &str) -> Option<u64> {
    let bias = (1_i64 << (E - 1)) - 1;
    let min = 1 - bias;
    let sign = u64::from(text.starts_with('-')) << (M + E);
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
    if mantissa == 0 || exp < min - i64::from(M) - 1 {
        return Some(sign);
    }
    if exp > bias {
        return Some(sign | (((1_u64 << E) - 1) << M));
    }
    let normalized = u128::from(mantissa << zeros);
    let shift = 63 - i64::from(M) + (min - exp).max(0);
    let keep = (normalized >> shift) as u64;
    let remainder = normalized & ((1 << shift) - 1);
    let half = 1 << (shift - 1);
    let round = remainder > half || (remainder == half && keep & 1 == 1);
    // The implicit leading one contributes one to the biased exponent.
    let bits = (((exp - min).max(0) as u64) << M) + keep + u64::from(round);
    Some(sign | bits)
}

#[cfg(test)]
mod tests {
    use super::float32;
    #[test]
    fn rounded_hex_weights() {
        for (s, expected) in [
            ("0x1.000001p0", 1.0_f32),
            ("0x1.00000100000000001p0", 1.0 + f32::EPSILON),
            ("-0x_1.000003p0", -1.0 - 2.0 * f32::EPSILON),
            ("0x1.fffffep127", f32::MAX),
            ("0x1.ffffffp127", f32::INFINITY),
            ("-0x1p1024", f32::NEG_INFINITY),
            ("0x1p-150", 0.0),
            ("0x1.0000000000000001p-150", f32::from_bits(1)),
            ("0x1.8p-149", f32::from_bits(2)),
            ("0x.ffffffp-126", f32::MIN_POSITIVE),
            ("-0x1p-200", -0.0),
        ] {
            assert_eq!(float32(s).unwrap().to_bits(), expected.to_bits(), "{s}");
        }
        for s in ["-NaN", "+NaN", "1__0", "0x1p_1", "0_x1p1"] {
            assert!(float32(s).is_none(), "{s}");
        }
    }
}

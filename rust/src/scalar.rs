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

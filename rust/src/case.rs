//! Go 1.27 uses Unicode 17 simple mappings, one rune at a time.
use std::borrow::Cow;

// Rust 1.101 includes Unicode 18 case pairs unknown to Go 1.27. The
// contiguous block below had no case mappings in Unicode 17.
fn added_after_go(c: char) -> bool {
    matches!(
        c,
        '\u{277}'
            | '\u{27c}'
            | '\u{a7dd}'
            | '\u{a7e2}'
            | '\u{ab4b}'
            | '\u{ab4c}'
            | '\u{ab6c}'
            | '\u{ab6d}'
            | '\u{1df40}'..='\u{1df7f}'
    )
}

fn simple_lower(c: char) -> char {
    if added_after_go(c) {
        return c;
    }
    // The first scalar also handles U+0130, whose full lowercase adds a dot.
    c.to_lowercase().next().unwrap()
}

fn simple_upper(c: char) -> char {
    if added_after_go(c) {
        return c;
    }
    // Greek vowels with iota subscript have a simple titlecase counterpart
    // even though full uppercase expands to multiple characters.
    match c {
        '\u{1f80}'..='\u{1f87}' | '\u{1f90}'..='\u{1f97}' | '\u{1fa0}'..='\u{1fa7}' => {
            char::from_u32(c as u32 + 8).unwrap()
        }
        '\u{1fb3}' => '\u{1fbc}',
        '\u{1fc3}' => '\u{1fcc}',
        '\u{1ff3}' => '\u{1ffc}',
        _ => {
            let mut upper = c.to_uppercase();
            let first = upper.next().unwrap();
            if upper.next().is_none() { first } else { c }
        }
    }
}

pub(crate) fn lower(value: &str) -> Cow<'_, str> {
    if value
        .bytes()
        .all(|b| b.is_ascii() && !b.is_ascii_uppercase())
    {
        return Cow::Borrowed(value);
    }
    if value.is_ascii() {
        return Cow::Owned(value.to_ascii_lowercase());
    }
    Cow::Owned(value.chars().map(simple_lower).collect())
}

pub(crate) fn lower_into<'a>(value: &'a str, buf: &'a mut [u8; 64]) -> Cow<'a, str> {
    if value
        .bytes()
        .all(|b| b.is_ascii() && !b.is_ascii_uppercase())
    {
        return Cow::Borrowed(value);
    }
    if value.is_ascii() && value.len() <= buf.len() {
        let dst = &mut buf[..value.len()];
        dst.copy_from_slice(value.as_bytes());
        dst.make_ascii_lowercase();
        return Cow::Borrowed(std::str::from_utf8(dst).unwrap());
    }
    if value.is_ascii() {
        return Cow::Owned(value.to_ascii_lowercase());
    }
    Cow::Owned(value.chars().map(simple_lower).collect())
}

pub(crate) fn upper(value: &str) -> String {
    if value.is_ascii() {
        return value.to_ascii_uppercase();
    }
    value.chars().map(simple_upper).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires the reference Go toolchain"]
    fn simple_case_against_go() {
        let output = std::process::Command::new("go")
            .args(["run", "-mod=readonly", "./tests/testdata/unicode", "-case"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let expected: Vec<[u32; 3]> = serde_json::from_slice(&output.stdout).unwrap();
        let mut changes = expected.into_iter().peekable();
        for c in char::MIN..=char::MAX {
            let code = c as u32;
            let [_, upper, lower] = changes.next_if(|row| row[0] == code).unwrap_or([code; 3]);
            assert_eq!(simple_upper(c) as u32, upper, "uppercase U+{code:04X}");
            assert_eq!(simple_lower(c) as u32, lower, "lowercase U+{code:04X}");
        }
        assert!(changes.next().is_none());
    }

    #[test]
    fn go_simple_mapping() {
        assert!(matches!(lower("example.org"), Cow::Borrowed(_)));
        assert_eq!(lower("İΟΣ"), "iοσ");
        assert_eq!(upper("ßﬀıσςᾀᾳῃῳ"), "ßﬀIΣΣᾈᾼῌῼ");
        assert_eq!(lower("\u{a7dd}\u{1df40}"), "\u{a7dd}\u{1df40}");
        assert_eq!(upper("\u{277}\u{1df41}"), "\u{277}\u{1df41}");
    }
}

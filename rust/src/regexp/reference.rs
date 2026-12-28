//! Shared by the table generator and the Go differential test only.
use regex_syntax::hir::{Class, ClassUnicode, ClassUnicodeRange, HirKind};

pub fn ranges(values: &serde_json::Value) -> ClassUnicode {
    let mut result = ClassUnicode::empty();
    let (pairs, rest) = values.as_array().unwrap().as_chunks::<2>();
    assert!(rest.is_empty());
    for pair in pairs {
        let a = pair[0].as_u64().unwrap() as u32;
        let b = pair[1].as_u64().unwrap() as u32;
        // Clip UTF-16 surrogate endpoints out of the scalar domain.
        let a = char::from_u32(a).unwrap_or('\u{e000}');
        let b = char::from_u32(b).unwrap_or('\u{d7ff}');
        if a <= b {
            result.push(ClassUnicodeRange::new(a, b));
        }
    }
    result
}

pub fn parsed(pattern: &str, fold: bool) -> Option<ClassUnicode> {
    let h = regex_syntax::ParserBuilder::new()
        .case_insensitive(fold)
        .build()
        .parse(pattern)
        .ok()?;
    match h.kind() {
        HirKind::Class(Class::Bytes(c)) if c.ranges().is_empty() => Some(ClassUnicode::empty()),
        HirKind::Class(Class::Unicode(c)) => Some(c.clone()),
        HirKind::Literal(l) => {
            let c = std::str::from_utf8(&l.0).ok()?.chars().next()?;
            Some(ClassUnicode::new([ClassUnicodeRange::new(c, c)]))
        }
        k => panic!("{pattern}: {k:?}"),
    }
}

pub fn oracle() -> serde_json::Value {
    let go = std::process::Command::new("go")
        .args(["run", "-mod=readonly", "./tests/testdata/unicode"])
        .output()
        .expect("run Go Unicode oracle");
    assert!(
        go.status.success(),
        "{}",
        String::from_utf8_lossy(&go.stderr)
    );
    serde_json::from_slice(&go.stdout).unwrap()
}

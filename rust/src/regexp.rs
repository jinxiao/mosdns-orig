//! Translate Go regexp escapes once, when a policy or rule file is loaded.
//! Search and capture-free set matching still use Rust's regex automata.
use anyhow::{Result, ensure};
use regex::RegexSet;

pub fn compile(patterns: impl IntoIterator<Item = impl AsRef<str>>) -> Result<RegexSet> {
    let expressions = patterns
        .into_iter()
        .map(|s| translate(s.as_ref()))
        .collect::<Result<Vec<_>>>()?;
    Ok(RegexSet::new(expressions)?)
}

fn translate(pattern: &str) -> Result<String> {
    let mut out = String::with_capacity(pattern.len());
    let mut chars = pattern.chars();
    let mut posix = true;
    while let Some(ch) = chars.next() {
        match ch {
            '[' => class(&mut chars, &mut out, &mut posix)?,
            '\\' if chars.as_str().starts_with('Q') => {
                chars.next();
                let rest = chars.as_str();
                let (quoted, tail) = rest.split_once(r"\E").unwrap_or((rest, ""));
                out.push_str(&regex::escape(quoted));
                chars = tail.chars();
            }
            '\\' => {
                escape(&mut chars, &mut out, false)?;
            }
            _ => out.push(ch),
        }
    }
    Ok(out)
}

// Rust supports nested classes and set operations. Go parses one character
// or range at a time. Escape all metacharacters other than range separators.
fn class(chars: &mut std::str::Chars<'_>, out: &mut String, posix: &mut bool) -> Result<()> {
    out.push('[');
    if chars.as_str().starts_with('^') {
        chars.next();
        out.push('^');
    }
    let mut first = true;
    loop {
        let rest = chars.as_str();
        if !first && rest.starts_with(']') {
            chars.next();
            out.push(']');
            return Ok(());
        }
        first = false;
        if *posix && let Some(group) = rest.strip_prefix("[:") {
            if let Some((name, tail)) = group.split_once(":]") {
                ensure!(
                    matches!(
                        name.strip_prefix('^').unwrap_or(name),
                        "alnum"
                            | "alpha"
                            | "ascii"
                            | "blank"
                            | "cntrl"
                            | "digit"
                            | "graph"
                            | "lower"
                            | "print"
                            | "punct"
                            | "space"
                            | "upper"
                            | "word"
                            | "xdigit"
                    ),
                    "invalid POSIX class"
                );
                out.push_str(&rest[..rest.len() - tail.len()]);
                *chars = tail.chars();
                continue;
            }
            // No more class terminators. Avoid rescanning a long suffix.
            *posix = false;
        }
        if !class_char(chars, out)? {
            continue;
        }
        let rest = chars.as_str();
        if rest.starts_with('-') && !rest.starts_with("-]") {
            chars.next();
            out.push('-');
            ensure!(class_char(chars, out)?, "expected a single range endpoint");
        }
    }
}

fn class_char(chars: &mut std::str::Chars<'_>, out: &mut String) -> Result<bool> {
    let Some(ch) = chars.next() else {
        anyhow::bail!("unterminated regexp class")
    };
    if ch == '\\' {
        return escape(chars, out, true);
    }
    if matches!(ch, '[' | ']' | '^' | '&' | '~' | '-') {
        out.push('\\');
    }
    out.push(ch);
    Ok(true)
}

// Return whether the escape denotes a single character.
fn escape(chars: &mut std::str::Chars<'_>, out: &mut String, in_class: bool) -> Result<bool> {
    use std::fmt::Write;
    let Some(code) = chars.next() else {
        anyhow::bail!("trailing backslash in regexp")
    };
    match code {
        '0'..='7' => {
            let mut value = code.to_digit(8).unwrap();
            ensure!(
                value == 0 || chars.clone().next().is_some_and(|c| c.is_digit(8)),
                "invalid regexp backreference"
            );
            for _ in 0..2 {
                let Some(next) = chars.clone().next().and_then(|c| c.to_digit(8)) else {
                    break;
                };
                chars.next();
                value = value * 8 + next;
            }
            write!(out, r"\x{{{value:x}}}").unwrap();
        }
        'p' | 'P' | 'x' => {
            out.push('\\');
            out.push(code);
            let rest = chars.as_str();
            if rest.starts_with('{') {
                let end = rest
                    .find('}')
                    .ok_or_else(|| anyhow::anyhow!("unterminated regexp escape"))?;
                let arg = &rest[1..end];
                if code != 'x'
                    && let Some(negated) = arg.strip_prefix('^')
                {
                    out.pop();
                    out.push(if code == 'p' { 'P' } else { 'p' });
                    write!(out, "{{{negated}}}").unwrap();
                } else {
                    out.push_str(&rest[..=end]);
                }
                *chars = rest[end + 1..].chars();
            } else {
                out.extend(chars.take(if code == 'x' { 2 } else { 1 }));
            }
            return Ok(code == 'x');
        }
        // Go's Perl classes are ASCII. Its \s excludes vertical tab.
        'd' | 'D' | 'w' | 'W' | 's' | 'S' => {
            out.push_str(match code {
                'd' => "[0-9]",
                'D' => "[^0-9]",
                'w' => "[a-zA-Z0-9_]",
                'W' => "[^a-zA-Z0-9_]",
                's' => r"[\t\n\f\r ]",
                _ => r"[^\t\n\f\r ]",
            });
            return Ok(false);
        }
        'b' | 'B' if !in_class => write!(out, r"(?-u:\{code})").unwrap(),
        'u' | 'U' => anyhow::bail!("use a hexadecimal regexp escape"),
        _ => {
            out.push('\\');
            out.push(code);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn go_escapes() {
        let is_match = |pattern: &str, text: &str| compile([pattern]).unwrap().is_match(text);
        assert!(is_match(r"^\Qfoo[.]\E\056\141$", "foo[.].a"));
        assert!(is_match(r"^\Q[a.*", "[a.*"));
        assert!(is_match(r"^\\Q$", r"\Q"));
        assert!(is_match(r"^[]a[[:digit:]]+$", "1][a2"));
        assert!(is_match(r"^[\d&&~]+$", "1&~"));
        assert!(is_match(r"^\D\W\S$", "٢文\u{b}"));
        assert!(is_match(r"\bx\b", "汉x字"));
        assert!(!is_match(r"\w", "字"));
        assert!(is_match(r"^[--9]$", "."));
        assert!(is_match(r"^[\d--a]$", "-"));
        assert!(is_match(r"^[\x{41}-\x5a]$", "Z"));
        assert!(is_match(r"^[\p{^Han}]$", "Z"));
        for bad in [r"[a--b]", r"[[:bogus:]]", r"\u0061", r"[a-\d]", r"\1"] {
            assert!(compile([bad]).is_err(), "{bad}");
        }
        assert!(compile([r"[\Q]"]).is_err());
    }
}

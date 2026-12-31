//! Translate Go regexp escapes once, when a policy or rule file is loaded.
//! Search and capture-free set matching still use Rust's regex automata.
use anyhow::{Result, ensure};
use regex_automata::{Input, MatchKind, PatternSet, meta::Regex, nfa::thompson::WhichCaptures};
use regex_syntax::hir::{Hir, HirKind, Look};
mod depth;
mod prefix;
#[cfg(test)]
mod reference;
mod unicode;

// A very small property name can expand into several ranges. Limit
// additional syntax before building any automata, across the entire set.
const MAX_EXPANSION: usize = 4 << 20;

// Match regex::RegexSet's per-automaton limits. Split only on size
// errors, and bound the total number of automata (and lazy DFA caches).
const NFA_LIMIT: usize = 10 << 20;
const MAX_SETS: usize = 8;

#[derive(Default)]
pub struct Patterns(Vec<Regex>);

impl Patterns {
    fn build(hirs: &[Hir], limit: usize) -> Result<Self> {
        let mut result = Self(Vec::new());
        if !hirs.is_empty() {
            result.append(hirs, limit)?;
        }
        Ok(result)
    }

    fn append(&mut self, hirs: &[Hir], limit: usize) -> Result<()> {
        ensure!(self.0.len() < MAX_SETS, "regexp set too large");
        let config = Regex::config()
            .match_kind(MatchKind::All)
            .which_captures(WhichCaptures::None)
            .hybrid_cache_capacity(2 << 20)
            .nfa_size_limit(Some(limit));
        match Regex::builder().configure(config).build_many_from_hir(hirs) {
            Ok(re) => self.0.push(re),
            Err(e) if e.size_limit().is_some() && hirs.len() > 1 => {
                let (left, right) = hirs.split_at(hirs.len() / 2);
                self.append(left, limit)?;
                self.append(right, limit)?;
            }
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }

    pub fn is_match(&self, name: &str) -> bool {
        self.0.iter().any(|re| re.is_match(name))
    }

    // The hosts and redirect tables index their values in pattern order.
    // Keep that order both within an automaton and across split points.
    pub fn first_match(&self, name: &str) -> Option<usize> {
        let mut offset = 0;
        for re in &self.0 {
            if re.is_match(name) {
                if re.pattern_len() == 1 {
                    return Some(offset);
                }
                let mut hits = PatternSet::new(re.pattern_len());
                re.which_overlapping_matches(&Input::new(name), &mut hits);
                return hits.iter().next().map(|id| offset + id.as_usize());
            }
            offset += re.pattern_len();
        }
        None
    }
}

pub fn compile(patterns: impl IntoIterator<Item = impl AsRef<str>>) -> Result<Patterns> {
    compile_set(patterns, None::<&mut fn(&str) -> Result<()>>)
}

pub fn compile_domains(
    patterns: Vec<String>,
    mut add_full: impl FnMut(&str) -> Result<()>,
) -> Result<Patterns> {
    compile_set(patterns, Some(&mut add_full))
}

fn exact_name(hir: &Hir) -> Option<&str> {
    // HIR distinguishes text anchors from line anchors and resolves
    // escapes, alternatives and flags before indexing.
    let HirKind::Concat(parts) = hir.kind() else {
        return None;
    };
    let [start, text, end] = parts.as_slice() else {
        return None;
    };
    match (start.kind(), text.kind(), end.kind()) {
        (HirKind::Look(Look::Start), HirKind::Literal(bytes), HirKind::Look(Look::End)) => {
            // Never lowercase a case-sensitive literal or trim a final dot.
            std::str::from_utf8(&bytes.0).ok()
        }
        _ => None,
    }
}

fn compile_set<F: FnMut(&str) -> Result<()>>(
    patterns: impl IntoIterator<Item = impl AsRef<str>>,
    mut add_full: Option<&mut F>,
) -> Result<Patterns> {
    let mut budget = MAX_EXPANSION;
    let mut expressions = Vec::new();
    let mut deep = Vec::new();
    for s in patterns {
        let input = s.as_ref();
        let (pattern, nested) = translate(input, input.len().saturating_add(budget))?;
        budget = budget
            .checked_sub(pattern.len().saturating_sub(input.len()))
            .ok_or_else(|| anyhow::anyhow!("regexp expansion too large"))?;
        // Avoid building and discarding an AST for known deep groups.
        // Concatenation, repetition and classes also count towards the
        // parser's limit, so still handle NestLimitExceeded below.
        let hir = if nested {
            None
        } else {
            match regex_syntax::parse(&pattern) {
                Err(regex_syntax::Error::Parse(e))
                    if matches!(e.kind(), regex_syntax::ast::ErrorKind::NestLimitExceeded(_)) =>
                {
                    None
                }
                result => Some(result?),
            }
        };
        let Some(hir) = hir else {
            deep.push((expressions.len(), pattern));
            expressions.push(Hir::empty());
            continue;
        };
        // Only boolean domain matchers can merge literals into full names.
        // For value lookups (hosts, redirect) this would change precedence.
        if let Some(add_full) = &mut add_full
            && let Some(name) = exact_name(&hir)
        {
            add_full(name)?;
        } else {
            expressions.push(hir);
        }
    }
    if deep.is_empty() {
        return Patterns::build(&expressions, NFA_LIMIT);
    }
    depth::on_stack(|| {
        for (id, pattern) in deep {
            expressions[id] = depth::parse(&pattern)?;
        }
        Patterns::build(&expressions, NFA_LIMIT)
    })
}

fn translate(pattern: &str, limit: usize) -> Result<(String, bool)> {
    let mut nested = false;
    let mut out = String::with_capacity(pattern.len());
    let mut chars = pattern.chars();
    let mut posix = true;
    let mut markers = Vec::new();
    let mut fold = false;
    // Track the largest product of counted repetitions in each group.
    // Siblings are independent. A zero-count subtree contributes nothing.
    let mut parents = Vec::new();
    let (mut siblings, mut atom) = (1u32, 1u32);
    let mut repeated = false;
    let mut pending = String::new();
    while let Some(ch) = chars.next() {
        let repeat = match ch {
            // A lazy suffix is consumed with its quantifier below. Any
            // independent '?' applies even to a preceding repetition.
            '?' => {
                out.push_str("{0,1}");
                Some(1)
            }
            '*' | '+' => {
                out.push(ch);
                Some(1)
            }
            '{' => count(&mut chars, &mut out),
            _ => None,
        };
        if let Some(n) = repeat {
            ensure!(!repeated, "stacked regexp repetition");
            ensure!(
                n <= 1000 && atom * n <= 1000,
                "invalid regexp repetition count"
            );
            atom *= n;
            repeated = true;
            if chars.as_str().starts_with('?') {
                chars.next();
                out.push('?');
            }
            continue;
        }
        repeated = false;
        // Standalone flags and empty quoted strings create no atom in Go.
        // A following quantifier still applies to the preceding expression.
        if ch == '\\'
            && let Some(rest) = chars.as_str().strip_prefix(r"Q\E")
        {
            chars = rest.chars();
            continue;
        }
        if ch == '(' {
            let previous = fold;
            if group(&mut chars, &mut pending, &mut fold)? {
                out.push_str(&pending);
                pending.clear();
                parents.push((siblings.max(atom), previous));
                // Every open group adds one level in regex-syntax.
                nested |= parents.len() > 250;
                siblings = 1;
                atom = 1;
            }
            continue;
        }
        if !pending.is_empty() {
            out.push_str(&pending);
            pending.clear();
        }
        if ch == ')' {
            atom = siblings.max(atom);
            (siblings, fold) = parents
                .pop()
                .ok_or_else(|| anyhow::anyhow!("unexpected ')'"))?;
            out.push(ch);
            continue;
        }
        siblings = siblings.max(atom);
        atom = 1;
        match ch {
            '{' => out.push_str(r"\{"),
            '[' => class(&mut chars, &mut out, &mut posix, fold, limit, &mut markers)?,
            '\\' if chars.as_str().starts_with(['p', 'P']) => {
                let (body, exact) = property(&mut chars, fold)?;
                if exact {
                    out.push_str("(?-i:");
                }
                out.push_str(&body);
                if exact {
                    out.push(')');
                }
                ensure!(out.len() <= limit, "regexp expansion too large");
            }
            '\\' if chars.as_str().starts_with('Q') => {
                chars.next();
                let rest = chars.as_str();
                let (quoted, tail) = rest.split_once(r"\E").unwrap_or((rest, ""));
                for c in quoted.chars() {
                    literal(&mut out, c as u32, fold);
                    ensure!(out.len() <= limit, "regexp expansion too large");
                }
                chars = tail.chars();
            }
            '\\' => {
                if let Some(value) = escape(&mut chars, &mut out, false)? {
                    if char::from_u32(value).is_none() {
                        markers.push((out.len(), value));
                    }
                    literal(&mut out, value, fold);
                }
            }
            _ if fold && !ch.is_ascii() => literal(&mut out, ch as u32, true),
            _ => out.push(ch),
        }
        ensure!(out.len() <= limit, "regexp expansion too large");
    }
    out.push_str(&pending);
    if !markers.is_empty() {
        out = prefix::translate(out, &markers)?;
    }
    Ok((out, nested))
}

// An empty class marks a single surrogate. This subtraction cannot be
// supplied as-is by a Go pattern, because we quote class operators.
const SURROGATE: &str = r"[\x{0}--\x{0}]";

// Go treats an incomplete or zero-padded count as a literal opening brace.
// Consume only a complete repetition, so long runs of '{' stay linear.
fn count(chars: &mut std::str::Chars<'_>, out: &mut String) -> Option<u32> {
    fn decimal(text: &str) -> Option<(u32, &str)> {
        let rest = text.trim_start_matches(|c: char| c.is_ascii_digit());
        let digits = &text[..text.len() - rest.len()];
        if digits.is_empty() || (digits.len() > 1 && digits.starts_with('0')) {
            return None;
        }
        Some((digits.parse().unwrap_or(u32::MAX), rest))
    }
    let body = chars.as_str();
    let (min, tail) = decimal(body)?;
    let (max, tail) = if let Some(upper) = tail.strip_prefix(',') {
        if upper.starts_with('}') {
            (min.max(1), upper)
        } else {
            decimal(upper)?
        }
    } else {
        (min, tail)
    };
    let tail = tail.strip_prefix('}')?;
    out.push('{');
    out.push_str(&body[..body.len() - tail.len()]);
    *chars = tail.chars();
    Some(if min <= max { max } else { u32::MAX })
}

// These matchers only use the boolean result. Discard capture names, which
// Go allows to be repeated or numeric. Normalize repeated or negated flags.
fn group(chars: &mut std::str::Chars<'_>, out: &mut String, fold: &mut bool) -> Result<bool> {
    let Some(body) = chars.as_str().strip_prefix('?') else {
        out.push('(');
        return Ok(true);
    };
    if let Some(named) = body.strip_prefix("P<").or_else(|| body.strip_prefix('<')) {
        let Some((name, tail)) = named.split_once('>') else {
            anyhow::bail!("unterminated capture name")
        };
        ensure!(
            !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
            "invalid capture name"
        );
        out.push('(');
        *chars = tail.chars();
        return Ok(true);
    }
    let mut enabled = String::new();
    let mut disabled = String::new();
    let mut negate = false;
    chars.next();
    for flag in chars.by_ref() {
        match flag {
            'i' | 's' | 'm' | 'U' => {
                if flag == 'i' {
                    *fold = !negate;
                }
                if negate {
                    enabled.retain(|c| c != flag);
                }
                let flags = if negate { &mut disabled } else { &mut enabled };
                if !flags.contains(flag) {
                    flags.push(flag);
                }
            }
            '-' if !negate => negate = true,
            ':' | ')' => {
                ensure!(
                    !negate || !disabled.is_empty(),
                    "missing negated regexp flag"
                );
                if flag == ':' || !enabled.is_empty() || !disabled.is_empty() {
                    out.push_str("(?");
                    out.push_str(&enabled);
                    if negate {
                        out.push('-');
                        out.push_str(&disabled);
                    }
                    out.push(flag);
                }
                return Ok(flag == ':');
            }
            _ => anyhow::bail!("invalid regexp group"),
        }
    }
    anyhow::bail!("unterminated regexp group")
}

// Go recognizes category aliases and full script names, with optional
// punctuation. Do not pass arbitrary Rust property expressions through.
fn property(chars: &mut std::str::Chars<'_>, fold: bool) -> Result<(String, bool)> {
    let mut negative = chars.next() == Some('P');
    let mut rest = chars.as_str();
    let name = if let Some(body) = rest.strip_prefix('{') {
        let (mut name, tail) = body
            .split_once('}')
            .ok_or_else(|| anyhow::anyhow!("unterminated Unicode class"))?;
        if let Some(plain) = name.strip_prefix('^') {
            negative = !negative;
            name = plain;
        }
        *chars = tail.chars();
        name
    } else {
        chars
            .next()
            .ok_or_else(|| anyhow::anyhow!("missing Unicode class"))?;
        rest = &rest[..rest.len() - chars.as_str().len()];
        rest
    };
    let key = name.replace([' ', '_', '-'], "").to_ascii_lowercase();
    let (body, exact) =
        unicode::lookup(&key, fold).ok_or_else(|| anyhow::anyhow!("unknown Unicode class"))?;
    Ok((
        if negative {
            format!("[^{body}]")
        } else {
            body.to_owned()
        },
        exact,
    ))
}

// Some Go classes (notably LC) are not closed under Rust case folding.
// Fold the other members separately, then union them before negation.
fn merge_fixed(out: &mut String, start: usize, fixed: &str) -> Result<()> {
    let negative = out[start..].starts_with("[^");
    let prefix = start + 1 + usize::from(negative);
    let mut members = String::new();
    if out.len() > prefix {
        let other = format!("[{}]", &out[prefix..]);
        let parsed = regex_syntax::ParserBuilder::new()
            .case_insensitive(true)
            .build()
            .parse(&other)?;
        use regex_syntax::hir::HirKind;
        match parsed.kind() {
            HirKind::Literal(literal) => {
                use std::fmt::Write;
                for ch in std::str::from_utf8(&literal.0)?.chars() {
                    write!(members, r"\x{{{:x}}}", ch as u32).unwrap();
                }
            }
            HirKind::Class(class) if class.is_empty() => (),
            HirKind::Class(_) => members = parsed.to_string(),
            _ => anyhow::bail!("invalid folded regexp class"),
        }
    }
    out.truncate(start);
    out.push_str(if negative { "(?-i:[^" } else { "(?-i:[" });
    out.push_str(fixed);
    out.push_str(&members);
    out.push_str("])");
    Ok(())
}

// Rust supports nested classes and set operations. Go parses one character
// or range at a time. Escape all metacharacters other than range separators.
fn class(
    chars: &mut std::str::Chars<'_>,
    out: &mut String,
    posix: &mut bool,
    fold: bool,
    limit: usize,
    markers: &mut Vec<(usize, u32)>,
) -> Result<()> {
    let start = out.len();
    let mut fixed = String::new();
    out.push('[');
    if chars.as_str().starts_with('^') {
        chars.next();
        out.push('^');
    }
    // Go collapses repeated occurrences of the same code point to a
    // singleton, including a range whose endpoints are identical.
    let mut singleton = None;
    let mut first = true;
    loop {
        let rest = chars.as_str();
        if !first && rest.starts_with(']') {
            chars.next();
            if let Some(value) = singleton {
                out.truncate(start + 1);
                markers.push((out.len(), value));
                out.push_str(SURROGATE);
            }
            if !fixed.is_empty() {
                return merge_fixed(out, start, &fixed);
            }
            out.push(']');
            return Ok(());
        }
        let single = first && out.len() == start + 1;
        let prior = singleton.take();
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
        if rest.starts_with(r"\p") || rest.starts_with(r"\P") {
            chars.next();
            let (body, exact) = property(chars, fold)?;
            if exact {
                fixed.push_str(&body);
            } else {
                out.push_str(&body);
            }
            ensure!(
                out.len() + fixed.len() <= limit,
                "regexp expansion too large"
            );
            continue;
        }
        let Some(lo) = class_char(chars, out)? else {
            continue;
        };
        let rest = chars.as_str();
        let hi = if rest.starts_with('-') && !rest.starts_with("-]") {
            chars.next();
            class_char(chars, out)?
                .ok_or_else(|| anyhow::anyhow!("expected a single range endpoint"))?
        } else {
            lo
        };
        ensure!(lo <= hi, "invalid regexp range");
        // Preserve ordering before clipping UTF-16 surrogate endpoints.
        let low = char::from_u32(lo).unwrap_or('\u{e000}');
        let high = char::from_u32(hi).unwrap_or('\u{d7ff}');
        if low > high {
            if lo == hi && (single || prior == Some(lo)) {
                singleton = Some(lo);
            }
            // Keep the empty set if any other member follows.
            if prior.is_none() || singleton.is_none() {
                out.push_str(r"[^\p{Any}]");
            }
        } else {
            if lo != low as u32 || hi != high as u32 {
                out.push_str(r"[^\p{Any}]");
            }
            class_literal(out, low);
            if low != high {
                out.push('-');
                class_literal(out, high);
            }
            if fold {
                for &(_, other) in extra_folds(lo, hi) {
                    class_literal(out, char::from_u32(other).unwrap());
                }
            }
        }
        ensure!(
            out.len() + fixed.len() <= limit,
            "regexp expansion too large"
        );
    }
}

fn class_char(chars: &mut std::str::Chars<'_>, out: &mut String) -> Result<Option<u32>> {
    match chars.next() {
        None => anyhow::bail!("unterminated regexp class"),
        Some('\\') => escape(chars, out, true),
        Some(c) => Ok(Some(c as u32)),
    }
}

fn class_literal(out: &mut String, ch: char) {
    if matches!(ch, '[' | ']' | '^' | '&' | '~' | '-' | '\\') {
        out.push('\\');
    }
    out.push(ch);
}

fn extra_folds(low: u32, high: u32) -> &'static [(u32, u32)] {
    let pairs = unicode::FOLDS;
    if pairs.first().is_none_or(|p| high < p.0) {
        return &[];
    }
    let tail = &pairs[pairs.partition_point(|p| p.0 < low)..];
    &tail[..tail.partition_point(|p| p.0 <= high)]
}

fn literal(out: &mut String, value: u32, fold: bool) {
    let Some(c) = char::from_u32(value) else {
        out.push_str(SURROGATE);
        return;
    };
    let extra = if fold { extra_folds(value, value) } else { &[] };
    if !extra.is_empty() {
        out.push('[');
        class_literal(out, c);
        for &(_, other) in extra {
            class_literal(out, char::from_u32(other).unwrap());
        }
        out.push(']');
        return;
    }
    if regex_syntax::is_meta_character(c) {
        out.push('\\');
    }
    out.push(c);
}

// Single-character escapes return a code point. Classes and assertions
// emit their expression directly and cannot be range endpoints.
fn escape(
    chars: &mut std::str::Chars<'_>,
    out: &mut String,
    in_class: bool,
) -> Result<Option<u32>> {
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
            return Ok(Some(value));
        }
        'x' => {
            let rest = chars.as_str();
            let (digits, tail) = if let Some(rest) = rest.strip_prefix('{') {
                rest.split_once('}')
                    .ok_or_else(|| anyhow::anyhow!("unterminated regexp escape"))?
            } else {
                rest.split_at_checked(2)
                    .ok_or_else(|| anyhow::anyhow!("invalid regexp escape"))?
            };
            ensure!(
                digits.bytes().all(|b| b.is_ascii_hexdigit()),
                "invalid hexadecimal escape"
            );
            let value = u32::from_str_radix(digits, 16)?;
            ensure!(value <= char::MAX as u32, "regexp escape out of range");
            *chars = tail.chars();
            return Ok(Some(value));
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
        }
        'b' | 'B' if !in_class => write!(out, r"(?-u:\{code})").unwrap(),
        'A' | 'z' if !in_class => write!(out, r"\{code}").unwrap(),
        _ => {
            return Ok(Some(match code {
                'a' => 7,
                'f' => 12,
                'n' => 10,
                'r' => 13,
                't' => 9,
                'v' => 11,
                _ if code.is_ascii() && !code.is_ascii_alphanumeric() => code as u32,
                _ => anyhow::bail!("invalid regexp escape"),
            }));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_depth_hint_counts_only_open_groups() {
        let hint = |s: &str| translate(s, MAX_EXPANSION).unwrap().1;
        for count in [249, 250, 251, 999] {
            let pattern = format!("{}x{}", "(".repeat(count), ")".repeat(count));
            assert_eq!(hint(&pattern), count > 250);
            assert_eq!(regex_syntax::parse(&pattern).is_err(), hint(&pattern));
        }
        for text in [r"\(", r"[(]", r"\Q(\E", "(?i)", "(x)"] {
            assert!(!hint(&text.repeat(300)));
        }
        let mixed = format!("{}(?i:^a[b]$){}", "(".repeat(249), ")".repeat(249));
        assert!(!hint(&mixed));
        assert!(regex_syntax::parse(&mixed).is_err());
        let matcher = compile([mixed]).unwrap();
        assert!(matcher.is_match("AB"));
        assert!(!matcher.is_match("abx"));

        // Removing outer captures must leave internal capture numbers
        // and scoped flag overrides usable in the original expression.
        let nested = format!("{}(?i:^(a)(?-i:(B))c$){}", "(".repeat(300), ")".repeat(300));
        let matcher = compile([nested]).unwrap();
        for (input, want) in [
            ("ABC", true),
            ("aBc", true),
            ("abc", false),
            ("aBCd", false),
        ] {
            assert_eq!(matcher.is_match(input), want, "{input}");
        }
    }

    #[test]
    fn deep_regexps_keep_indices_and_go_height_limits() {
        let grouped = |name: &str, depth: usize| {
            format!("{}{}{}", "(".repeat(depth), name, ")".repeat(depth))
        };
        let set = compile(["^first$".into(), grouped("abc", 999), "^last$".into()]).unwrap();
        for (id, name) in ["first", "abc", "last"].iter().enumerate() {
            assert_eq!(set.first_match(name), Some(id));
        }
        assert_eq!(set.first_match("none"), None);
        for (body, limit) in [
            ("a|b", 999),
            ("a|b|bc", 998),
            ("a|bc|b", 996),
            ("a|ab|abc", 995),
            ("a|ab|ac", 997),
            ("ab|ac|bc|bd", 997),
            ("a|(?:ab)", 997),
            ("[ab]|[ba]c|[ab]cd", 995),
            ("[ab]a|[ab]b", 998),
            ("a{2,2}|a{2,2}b|a{2,2}bc", 995),
            ("(?i:[a]|ab)", 997),
            ("(?s:.a)|.b", 997),
            ("(?i)a", 999),
            ("(?i:é|Éb|Ébc)", 995),
            ("(?i:σ|Σb|ςbc)", 995),
        ] {
            assert!(compile([grouped(body, limit)]).is_ok(), "{body}");
            assert!(compile([grouped(body, limit + 1)]).is_err(), "{body}");
        }
    }

    #[test]
    fn deep_repetitions_are_checked_before_simplification() {
        for end in ["){0}", "){1}"] {
            let nested = |depth| format!("{}b{}", "(?:a".repeat(depth), end.repeat(depth));
            assert!(compile([nested(500)]).is_ok());
            assert!(compile([nested(501)]).is_err());
        }
        let wrapped =
            |body: &str, depth| format!("{}{}{}", "(?:".repeat(depth), body, ")".repeat(depth));
        assert!(compile([wrapped("x", 5000)]).unwrap().is_match("x"));
        assert!(compile([wrapped("x", 16385)]).is_err());
        assert!(
            compile([wrapped(r"^\x{d800}$", 999)])
                .unwrap()
                .is_match("�")
        );
        assert!(!compile([wrapped(r"\x{d800}", 999)]).unwrap().is_match("�"));
        assert!(compile([wrapped(r"^\x{d800}$", 1025)]).is_err());
    }

    #[test]
    fn split_regexps_keep_the_original_value_indices() {
        let mut exprs: Vec<_> = (0..128)
            .map(|i| format!(r"^host{i:03}[a-z]\.test$"))
            .collect();
        exprs[31] = r"^host(064|065)".into();
        exprs[127] = r"\.test$".into();
        let parsed: Vec<_> = exprs
            .iter()
            .map(|s| regex_syntax::parse(s).unwrap())
            .collect();
        let sets = Patterns::build(&parsed, 32 << 10).unwrap();
        assert!(sets.0.len() > 1);
        let reference = regex::RegexSet::new(&exprs).unwrap();
        for i in 0..=128 {
            let name = format!("host{i:03}z.test");
            assert_eq!(
                sets.first_match(&name),
                reference.matches(&name).iter().next(),
                "{name}"
            );
            assert!(sets.is_match(&name));
        }
        assert_eq!(sets.first_match("miss"), None);
        assert!(!sets.is_match("miss"));
        assert!(Patterns::build(&parsed, 1).is_err());
        assert!(compile(["^valid$", "["]).is_err());
    }

    #[test]
    fn split_limit_is_enforced_across_the_entire_list() {
        let mut sets = Patterns(Vec::new());
        let hir = regex_syntax::parse("x{32}").unwrap();
        for _ in 0..MAX_SETS {
            sets.append(std::slice::from_ref(&hir), 4096).unwrap();
        }
        assert!(sets.append(&[hir], 4096).is_err());
    }

    #[test]
    fn exact_domains_preserve_regexp_semantics() {
        let patterns = [
            r"^A\.test$",
            r"\Aq[.]test\z",
            r"^\Qx+y.test\E$",
            r"^end\.$",
            r"^one|two$",
            r"^foo(?m)$",
            r"^(?i:fold)$",
            r"^x.y$",
            r"^cost\$",
            r"^$",
        ];
        let original = compile(patterns).unwrap();
        let mut full = hashbrown::HashSet::new();
        let rest = compile_domains(patterns.map(String::from).into(), |name| {
            full.insert(name.to_owned());
            Ok(())
        })
        .unwrap();
        assert_eq!(
            full,
            ["A.test", "q.test", "x+y.test", "end."]
                .map(String::from)
                .into()
        );
        for name in [
            "A.test",
            "a.test",
            "q.test",
            "x+y.test",
            "xxxy.test",
            "end",
            "end.",
            "one.test",
            "atwo",
            "foo\nbar",
            "FoLd",
            "xay",
            "cost$ly",
            "",
            "miss",
        ] {
            assert_eq!(
                original.is_match(name),
                full.contains(name) || rest.is_match(name),
                "{name:?}"
            );
        }
        assert!(compile_domains(vec![r"^bad[$".into()], |_| Ok(())).is_err());
    }

    #[test]
    fn go_groups_and_counts() {
        for (pattern, text) in [
            (r"^a(?i){2}b$", "aaB"),
            (r"^a+\Q\E?$", ""),
            (r"^a+(?i)?b$", "B"),
            (r"^a(?s)(?i){2}(.b)$", "aa!B"),
            (r"^(?P<1>foo)(?<1>bar)$", "foobar"),
            (r"^(?ii-m:foo)(?i-i:bar)$", "FOObar"),
            (r"^x{01}{}y{1,2}?(?)$", "x{01}{}yy"),
            (r"^x{unfinished$", "x{unfinished"),
            (r"^x{1,02}$", "x{1,02}"),
            (r"^(?:a{2}|b{1,4}){2}$", "aabbbb"),
            (r"^(?:(?:a{500}b{500}){2}|c)$", "c"),
        ] {
            assert!(compile([pattern]).unwrap().is_match(text), "{pattern}");
        }
        for bad in [
            r"(?x)foo",
            r"(?i-:foo)",
            r"(?<a.b>foo)",
            r"(?P<>foo)",
            r"a{501}\Q\E{2}",
            "x{1001}",
            "x{1001,}",
            "x{20,19}",
            "x{1,1001}",
            "x{9999999999999999999}",
            "x**",
            "x{2}+",
            "x???",
            "x++",
            "(a{501}){2}",
            "(?:a|b{10}){101}",
        ] {
            assert!(compile([bad]).is_err(), "{bad}");
        }
    }

    #[test]
    #[ignore = "requires the stable Go toolchain"]
    fn unicode_ranges_against_go() {
        let oracle = reference::oracle();
        for entry in oracle.as_object().unwrap().values() {
            for alias in entry["Aliases"].as_array().unwrap() {
                let name = alias.as_str().unwrap();
                for (prefix, key) in [("", "Plain"), ("(?i)", "Folded")] {
                    let mut expected = reference::ranges(&entry[key]);
                    for sign in ["p", "P"] {
                        if sign == "P" {
                            expected.negate();
                        }
                        let atom = format!(r"\{sign}{{{name}}}");
                        for pattern in [format!("{prefix}{atom}"), format!("{prefix}[{atom}]")] {
                            let (translated, _) = translate(&pattern, MAX_EXPANSION).unwrap();
                            let actual = reference::parsed(&translated, false).unwrap();
                            assert_eq!(actual, expected, "{pattern}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    #[ignore = "requires the stable Go toolchain"]
    fn unicode_literals_against_go() {
        for (c, want) in reference::folds() {
            for atom in [
                c.to_string(),
                format!(r"\x{{{:x}}}", c as u32),
                format!(r"\Q{c}\E"),
                format!("[{c}]"),
                format!("[{c}-{c}]"),
                format!("[^{c}]"),
            ] {
                let pattern = format!("(?i){atom}");
                let (translated, _) = translate(&pattern, MAX_EXPANSION).unwrap();
                let mut actual = reference::parsed(&translated, false).unwrap();
                if atom.starts_with("[^") {
                    actual.negate();
                }
                assert_eq!(actual, want, "{pattern}");
            }
        }
    }

    #[test]
    fn go_anchored_surrogate_prefix() {
        for (pattern, text, expected) in [
            (r"^\x{d800}(a|aa)$", "�aa", true),
            (r"^a(?:)\x{d800}$", "a�", false),
            (r"^a(?:(?i))\x{d800}$", "a�", false),
            (r"^(?:[a\x{d800}])\x{d800}$", "a�", false),
            (r"^(?:\x{d800}[ab]){2}$", "�a�b", false),
            (r"^(?:\x{d800}{2})+$", "�", false),
            (r"^(?:\x{d800}{2})+$", "��", true),
            (r"^\x{d800}+\x{dfff}?$", "�", true),
            (r"^\x{d800}+\x{d800}?$", "�", false),
        ] {
            assert_eq!(
                compile([pattern]).unwrap().is_match(text),
                expected,
                "{pattern}"
            );
        }
    }

    #[test]
    fn go_scalar_ranges_and_escapes() {
        let check = |pat: &str, s: &str| compile([pat]).unwrap().is_match(s);
        assert!(!check(r"\x{d800}", "�"));
        assert!(check(r"^\x{d800}$", "�"));
        assert!(check(r"\A[\x{dfff}]\z", "�"));
        assert!(check(r"^x\x{d800}x$", "x�x"));
        assert!(!check(r"\x{d800}$", "�"));
        assert!(!check(r"^[\x{d800}-\x{d801}]$", "�"));
        assert!(!check(r"^[\x{d800}\x{d801}]$", "�"));
        assert!(!check(r"^\x{fffd}\x{d800}$", "��"));
        assert!(check(r"^\(\x{d800}$", "(�"));
        for n in [994, 995] {
            let x = "a".repeat(n);
            assert_eq!(
                check(&format!(r"^{x}\x{{d800}}$"), &format!("{x}�")),
                n == 994
            );
        }
        assert!(check(r"^\x{d800}?x$", "x"));
        assert!(!check(r"[\x{d800}-\x{dfff}]", "x�"));
        assert!(check(r"[^\x{d800}-\x{dfff}]", "�"));
        assert!(check(r"[\x{d7ff}-\x{da00}]", "\u{d7ff}"));
        assert!(check(r"[\x{db00}-\x{e000}]", "\u{e000}"));
        assert!(check(r"[\x{0000000000d800}-\x{10FFFF}]", "😀"));
        assert!(check(r"(?i)^[\x{16ea0}-\x{16eb0}]$", "\u{16ebb}"));
        assert!(!check(r"(?i)^[^\x{16ea0}-\x{16eb0}]$", "\u{16ebb}"));
        assert!(check(r"(?i)^\x{16ea0}{2}$", "\u{16ebb}\u{16ea0}"));
        assert!(check("(?i)^\\Q[\u{16ea0}+\\E$", "[\u{16ebb}+"));
        assert!(check(r"\A\_\?\!\\\v\a\z", "_?!\\\u{b}\u{7}"));
        assert!(check(r"^[\\\]\[\^\-\&\~]+$", r"\[]^-&~"));
        for bad in [
            r"\x{110000}",
            r"\x{}",
            r"\x{+1}",
            r"\x{ 1 }",
            r"\x0",
            r"\x",
            r"\xFF\k",
            r"[\x{dfff}-\x{d800}]",
            r"[\b]",
            r"[\A]",
            r"\ü",
        ] {
            assert!(compile([bad]).is_err(), "{bad}");
        }
    }

    #[test]
    fn go_unicode_categories_and_folding() {
        let check = |pat: &str, s: &str| compile([pat]).unwrap().is_match(s);
        assert!(check(r"^\p{BE_Ria- erfe}$", "\u{16ea0}"));
        assert!(check(r"^\p{Latin}$", "\u{a7ce}"));
        assert!(check(r"^\p{Assigned}$", "\u{16ea0}"));
        assert!(!check(r"^\p{Cn}$", "\u{16ea0}"));
        assert!(check(r"^\P{Surrogate}$", "字"));
        assert!(!check(r"^[\p{Cs}]$", "x"));
        assert!(check(r"^\p{^Cs}$", "x"));
        assert!(check(r"^(?i:\p{Ll})(?-i:\p{Lu})$", "\u{16ea0}\u{16ea0}"));
        assert!(!check(r"^(?i:\p{Ll})\p{Ll}$", "\u{16ea0}\u{16ea0}"));
        assert!(check(r"(?i)^[\p{ll}]\p{Lu}$", "\u{16ea0}\u{16ebb}"));
        assert!(!check(r"(?i)^\p{LC}$", "\u{345}"));
        assert!(check(r"(?i)^[^_\p{Cased_Letter}]$", "\u{345}"));
        assert!(check(r"(?i)^[a-z\p{LC}]$", "A"));
        assert!(check(r"(?i)^[\p{LC}\pM]$", "\u{345}"));
        assert!(check(r"(?i)^[\P{LC}x]$", "X"));
        assert!(!check(r"(?i)^[\P{LC}x]$", "Y"));
        assert!(check(r"(?i)^\P{LC}$", "\u{345}"));
        for invalid in [
            r"\p{IsLatin}",
            r"\p{Latn}",
            r"\p{sc=Greek}",
            r"\p{Emoji}",
            r"[a-\pL]",
            r"\p{}",
        ] {
            assert!(compile([invalid]).is_err(), "{invalid}");
        }
        assert!(translate(r"\pC", 20).is_err());
    }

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

//! go-yaml treats raw NEL, LS and PS as line breaks inside quotes.
//! Granit treats them as ordinary text. Normalize only quoted tokens, never
//! ordinary backslash escapes, comments, or the contents of a block scalar.
use super::{Edits, Event, Parser, ScalarStyle};
use anyhow::{Result, ensure};
use std::borrow::Cow;

const UNICODE: [char; 3] = ['\u{85}', '\u{2028}', '\u{2029}'];
fn line(c: char) -> bool {
    matches!(c, '\r' | '\n') || UNICODE.contains(&c)
}

// Write one double-quoted token. Keep the original double-quoted escapes
// for the YAML parser, including escaped blanks next to physical breaks.
fn quoted(body: &str, double: bool) -> String {
    let mut out = String::from("\"");
    let mut chars = body.chars().peekable();
    while let Some(c) = chars.next() {
        let continuation = double && c == '\\' && chars.peek().is_some_and(|&ch| line(ch));
        if continuation || line(c) || matches!(c, ' ' | '\t') {
            let mut first = if continuation { chars.next() } else { Some(c) };
            let start = out.len();
            let mut pending = false;
            let mut seen = false;
            while let Some(ch) = first
                .take()
                .or_else(|| chars.next_if(|&ch| line(ch) || matches!(ch, ' ' | '\t')))
            {
                if !line(ch) {
                    if !seen {
                        out.push(ch);
                    }
                    continue;
                }
                if ch == '\r' {
                    chars.next_if_eq(&'\n');
                }
                if !seen {
                    seen = true;
                    out.truncate(start);
                    if continuation {
                        continue;
                    }
                    if !matches!(ch, '\u{2028}' | '\u{2029}') {
                        pending = true;
                        continue;
                    }
                }
                pending = false;
                out.push_str(match ch {
                    '\u{2028}' => r"\L",
                    '\u{2029}' => r"\P",
                    _ => r"\n",
                });
            }
            if pending {
                out.push(' ');
            }
        } else if double {
            out.push(c);
            if c == '\\'
                && let Some(escaped) = chars.next()
            {
                out.push(escaped);
            }
        } else {
            match c {
                '\'' => {
                    chars.next_if_eq(&'\'');
                }
                '"' | '\\' => out.push('\\'),
                _ => {}
            }
            out.push(c);
        }
    }
    out.push('"');
    out
}

pub(super) fn mask_continuations(data: &str) -> Cow<'_, str> {
    // Backslash followed by a raw Unicode break is a continuation in Go
    // and an unknown escape in Granit. Mask that break with the same byte
    // count of spaces for token discovery. Read the original spelling below.
    let mut probe = String::new();
    let mut pos = 0;
    for (i, ch) in data.match_indices(UNICODE) {
        if data[..i].ends_with('\\') {
            probe.push_str(&data[pos..i]);
            probe.push_str(if ch.len() == 2 { "  " } else { "   " });
            pos = i + ch.len();
        }
    }
    if pos == 0 {
        data.into()
    } else {
        probe.push_str(&data[pos..]);
        probe.into()
    }
}

pub(super) fn normalize<'a>(data: &'a str, budget: &serde_saphyr::Budget) -> Result<Cow<'a, str>> {
    if !data.contains(UNICODE) {
        return Ok(data.into());
    }
    let input = mask_continuations(data);
    let mut edits = Edits {
        data,
        output: String::new(),
        last: 0,
        bytes: budget.max_total_scalar_bytes,
        markers: Vec::new(),
    };
    let mut depth = 0;
    for item in Parser::new_from_str(&input).take(budget.max_events) {
        let Ok((event, span)) = item else { break };
        match event {
            Event::DocumentEnd { .. } => break,
            Event::MappingStart { .. } | Event::SequenceStart { .. } => {
                depth += 1;
                ensure!(depth <= budget.max_depth, "YAML nesting too deep");
            }
            Event::MappingEnd { .. } | Event::SequenceEnd { .. } => depth -= 1,
            Event::Scalar {
                style: style @ (ScalarStyle::SingleQuoted { .. } | ScalarStyle::DoubleQuoted { .. }),
                ..
            } => {
                let Some(raw) = span.slice(data).filter(|s| s.contains(UNICODE)) else {
                    continue;
                };
                let double = matches!(style, ScalarStyle::DoubleQuoted { .. });
                let quote = if double { '"' } else { '\'' };
                let Some(body) = raw.strip_prefix(quote).and_then(|s| s.strip_suffix(quote)) else {
                    continue;
                };
                edits.charge(raw.len())?;
                let replacement = quoted(body, double);
                edits.charge(replacement.len().saturating_sub(raw.len()))?;
                edits.replace(span, &replacement)?;
            }
            _ => {}
        }
    }
    if edits.last == 0 {
        return Ok(data.into());
    }
    edits.output.push_str(&data[edits.last..]);
    Ok(edits.output.into())
}

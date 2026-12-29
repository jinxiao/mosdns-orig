//! go-yaml treats raw NEL, LS and PS as line breaks inside quotes.
//! Granit treats them as ordinary text. Normalize only quoted tokens, never
//! ordinary backslash escapes, comments, or the contents of a block scalar.
use super::{Edits, Event, ScalarStyle, parser};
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
    let input = block_comments(mask_continuations(data), budget);
    let mut edits = Edits {
        data,
        output: String::new(),
        last: 0,
        bytes: budget.max_total_scalar_bytes,
        markers: Vec::new(),
    };
    let mut depth = 0;
    for item in parser(&input).take(budget.max_events) {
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

// An explicit digit or leading blank line can set a minimum indent.
// A shallower comment can terminate
// an empty block in Go. Granit reports InvalidBlockScalarIndent before
// checking the comment marker. Only correct that specific scanner error.
pub(super) fn block_comments<'a>(
    mut input: Cow<'a, str>,
    budget: &serde_saphyr::Budget,
) -> Cow<'a, str> {
    if !input.contains(" #") || !input.contains(['|', '>']) {
        return input;
    }
    use serde_saphyr::granit_parser::TokenType as T;
    use serde_saphyr::granit_parser::{ErrorKind, Scanner, StrInput};
    let mut left = budget.max_events.saturating_mul(4);
    let mut started = false;
    let mut offset = 0;
    while offset < input.len() {
        let source = &input[offset..];
        let scanner = Scanner::with_options(StrInput::new(source), super::options());
        let mut failure = None;
        for item in scanner.take(left) {
            left -= 1;
            let token = match item {
                Ok(token) => token,
                Err(e) => {
                    failure = Some(e);
                    break;
                }
            };
            match token.token_type() {
                T::StreamStart { .. } | T::TagDirective { .. } | T::VersionDirective { .. } => (),
                T::DocumentStart { .. } if started => break,
                T::DocumentEnd { .. } => break,
                _ => started = true,
            }
        }
        let Some(err) = failure else { break };
        if !matches!(err.kind(), ErrorKind::InvalidBlockScalarIndent) {
            break;
        }
        let Some(pos) = err.marker().byte_offset() else {
            break;
        };
        if source.as_bytes().get(pos) != Some(&b'#') {
            break;
        }
        let start = source[..pos].rfind(['\r', '\n']).map_or(0, |i| i + 1);
        if pos == start || !source[start..pos].bytes().all(|b| b == b' ') {
            break;
        }
        // Preserve byte counts for the Unicode separator pass. Resume
        // scanning after this comment so many short blocks stay linear.
        let next = source[pos..]
            .find(['\r', '\n'])
            .map_or(source.len(), |i| pos + i + 1);
        let at = offset + start;
        input.to_mut().replace_range(at..at + 1, "#");
        offset += next;
    }
    input
}

// Granit treats Unicode breaks as content even between keys. Locate tokens
// on an LF copy, then recover the original breaks inside multiline scalars.
// Alias normalization can insert blanks, so match breaks in order rather
// than using offsets from the unmodified file.
pub(super) fn layout<'a>(data: &'a str, budget: &serde_saphyr::Budget) -> Result<Cow<'a, str>> {
    let unicode = data.contains(UNICODE);
    // Granit adds an implicit final line break to unterminated blocks.
    // Preserve the Go spelling by decoding just the affected final block.
    let no_break = !data.ends_with(line);
    let blocks = data.contains(['|', '>']);
    let comments = blocks && data.contains(" #");
    if !unicode && !comments && !((no_break || data.contains('\t')) && blocks) {
        return Ok(data.into());
    }
    // Tab-only checks can reuse the already normalized source. Only
    // rewriting Unicode breaks can expose new alias keys.
    let lf;
    let input = if unicode {
        lf = data.replace(UNICODE, "\n");
        super::alias_keys(&lf, budget)?
    } else {
        Cow::Borrowed(data)
    };
    let input = if comments {
        block_comments(input, budget)
    } else {
        input
    };
    let mut separators = input
        .match_indices('\n')
        .zip(data.matches(['\n', '\u{85}', '\u{2028}', '\u{2029}']))
        .filter_map(|((i, _), s)| (s != "\n").then_some((i, s)))
        .peekable();
    let mut output = String::new();
    let mut last = 0;
    let mut previous_end = 0;
    let mut remaining = budget.max_total_scalar_bytes;
    let mut depth = 0;
    let mut options = super::options();
    options.block_scalar_eof_without_line_feed = true;
    let tokens = super::Parser::new_from_str_with_options(&input, options);
    for item in tokens.take(budget.max_events) {
        let (event, span) = item.map_err(|_| anyhow::anyhow!("invalid YAML layout"))?;
        let (style, value) = match event {
            Event::DocumentEnd { .. } => break,
            Event::MappingStart { .. } | Event::SequenceStart { .. } => {
                depth += 1;
                ensure!(depth <= budget.max_depth, "YAML nesting too deep");
                continue;
            }
            Event::MappingEnd { .. } | Event::SequenceEnd { .. } => {
                depth -= 1;
                continue;
            }
            Event::Scalar { style, value, .. } => (style, value),
            _ => continue,
        };
        let Some(mut range) = span.byte_range() else {
            continue;
        };
        // A quoted key on this line can itself contain "| #". Its
        // bytes cannot be part of the following scalar's header.
        let lower = previous_end.max(last);
        previous_end = range.end;
        ensure!(range.start >= lower, "overlapping YAML tokens");
        let block = matches!(
            style,
            ScalarStyle::Literal { .. } | ScalarStyle::Folded { .. }
        );
        let mut empty_block = false;
        if block {
            // The scanner stops the block before a tab that appears
            // short of the required indentation on a later line. Go
            // rejects it even when only whitespace or a comment follows.
            ensure!(
                input.as_bytes().get(range.end) != Some(&b'\t'),
                "tab in YAML block indentation"
            );
            // An empty block spans its own header. If the same marker
            // starts actual content it must also occur in the decoded
            // value. The LF probe has normalized all break characters.
            let marker = if matches!(style, ScalarStyle::Literal { .. }) {
                '|'
            } else {
                '>'
            };
            empty_block =
                input[range.clone()].starts_with(marker) && value.trim_matches('\n').is_empty();
            if !empty_block {
                let prefix = input[lower..range.start].trim_end_matches([' ', '\t', '\r', '\n']);
                let line = prefix.rsplit(['\n', '\r']).next().unwrap_or_default();
                let Some(pos) = line.match_indices(marker).find_map(|(pos, _)| {
                    let tail = line[pos + 1..]
                        .trim_start_matches(|ch: char| matches!(ch, '+' | '-' | '1'..='9'));
                    (tail.is_empty() || tail.trim_start_matches([' ', '\t']).starts_with('#'))
                        .then_some(pos)
                }) else {
                    continue;
                };
                // With implicit indentation, go-yaml is still scanning
                // indentation spaces at the first nonempty line. A tab
                // there is invalid. An explicit digit ends that scan before
                // the content, so tabs after the required spaces are data.
                if input.as_bytes().get(range.start) == Some(&b'\t') {
                    let indicator = line[pos + 1..]
                        .split([' ', '\t'])
                        .next()
                        .unwrap_or_default();
                    ensure!(
                        indicator.bytes().any(|b| b.is_ascii_digit()),
                        "tab in YAML block indentation"
                    );
                }
                range.start = lower + prefix.len() - line.len() + pos;
            }
        }
        let final_block = block && no_break && range.end == input.len();
        if !unicode && !final_block {
            continue;
        }
        while separators.next_if(|&(i, _)| i < range.start).is_some() {}
        if !final_block && separators.peek().is_none_or(|&(i, _)| i >= range.end) {
            continue;
        }
        ensure!(range.len() <= remaining, "YAML scalar budget exceeded");
        let mut raw = String::new();
        let mut pos = range.start;
        while let Some((i, s)) = separators.next_if(|&(i, _)| i < range.end) {
            raw.push_str(&input[pos..i]);
            raw.push_str(s);
            pos = i + 1;
        }
        raw.push_str(&input[pos..range.end]);
        // Except after CR (two line breaks, not CRLF), NEL folds like LF.
        // Preserve the plain spelling to keep
        // its implicit type, e.g. a date and time on separate lines.
        if matches!(style, ScalarStyle::Plain { .. })
            && !raw.contains(['\u{2028}', '\u{2029}'])
            && !raw.contains("\r\u{85}")
        {
            continue;
        }
        let replacement = match style {
            ScalarStyle::Plain { .. } => quoted(&raw.replace('\'', "''"), false),
            ScalarStyle::SingleQuoted { .. } | ScalarStyle::DoubleQuoted { .. } => {
                let double = matches!(style, ScalarStyle::DoubleQuoted { .. });
                let quote = if double { '"' } else { '\'' };
                let body = raw
                    .strip_prefix(quote)
                    .and_then(|s| s.strip_suffix(quote))
                    .ok_or_else(|| anyhow::anyhow!("invalid quoted YAML scalar"))?;
                quoted(body, double)
            }
            _ => {
                // Leave the following key and its indentation on a new line.
                // For explicit mapping keys Granit replaces span.indent
                // with the column of '?'. The start marker still points
                // just past the block indentation, before any extra spaces
                // that belong to a scalar with an explicit indent digit.
                let body = if final_block && !raw.contains(UNICODE) {
                    value.into_owned()
                } else {
                    // Every space in an empty block belongs to indentation.
                    let indent = if empty_block {
                        raw.len()
                    } else {
                        span.start.col()
                    };
                    block_value(&raw, indent)?
                };
                if !final_block && let Some(i) = input[range.clone()].rfind(['\r', '\n']) {
                    let end = range.start + i;
                    if input[end..range.end].trim().is_empty() {
                        range.end = end;
                    }
                }
                serde_json::to_string(&body)?
                    .replace('\u{2028}', r"\L")
                    .replace('\u{2029}', r"\P")
            }
        };
        ensure!(
            replacement.len() <= remaining,
            "YAML scalar budget exceeded"
        );
        remaining -= replacement.len();
        output.push_str(&input[last..range.start]);
        output.push_str(&replacement);
        last = range.end;
    }
    if !unicode && last == 0 {
        return Ok(match input {
            Cow::Borrowed(_) => data.into(),
            Cow::Owned(text) => Cow::Owned(text),
        });
    }
    output.push_str(&input[last..]);
    Ok(output.into())
}

// Only pass an isolated block to the YAML 1.1 scalar decoder. Fix its
// indent to one column, so the entire body stays literal text even when
// the original block belonged to a deeply nested mapping.
fn block_value(raw: &str, indent: usize) -> Result<String> {
    let raw = raw.replace("\r\n", "\n").replace('\r', "\n");
    let header = raw.split(line).next().unwrap_or_default();
    let mut block = String::new();
    block.push(if raw.starts_with('|') { '|' } else { '>' });
    block.push('1');
    if let Some(c) = header
        .split_whitespace()
        .next()
        .and_then(|h| h.chars().find(|&c| matches!(c, '+' | '-')))
    {
        block.push(c);
    }
    block.push('\n');
    for part in raw[header.len()..]
        .strip_prefix(line)
        .unwrap_or_default()
        .split_inclusive(line)
    {
        let n = part.bytes().take(indent).take_while(|&b| b == b' ').count();
        block.push(' ');
        block.push_str(&part[n..]);
    }
    serde_yaml_ng::from_str::<String>(&block)
        .map_err(|_| anyhow::anyhow!("invalid YAML block scalar"))
}

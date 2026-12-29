//! Go accepts tabs as flow separators and scalar content but not as
//! indentation for a block token, even on many whitespace-only lines.
use super::{ScalarStyle, StrInput, options};
use anyhow::{Result, ensure};
use serde_saphyr::granit_parser::{Scanner, TokenType as T};
use std::borrow::Cow;

// Yield only the first tab in the indentation of each physical line.
fn tabs(data: &str) -> impl Iterator<Item = (usize, usize)> + '_ {
    let body = data.strip_prefix('\u{feff}').unwrap_or(data);
    let mut start = data.len() - body.len();
    body.split_inclusive(['\r', '\n']).filter_map(move |line| {
        let offset = start;
        start += line.len();
        let text = line.trim_start_matches(' ');
        text.starts_with('\t')
            .then_some((offset, offset + line.len() - text.len()))
    })
}

// go-yaml scans through whitespace between adjacent comment lines,
// with a limited lookahead from the end of each comment.
fn comment_end(data: &str, start: usize) -> Option<usize> {
    let whitespace = [' ', '\t', '\r', '\n'];
    // Only the gap counts towards the lookahead. A comment may itself
    // exceed 512 bytes, including trailing spaces before its line break.
    let before = data[..start].trim_end_matches(whitespace);
    let line = before.rsplit(['\n', '\r']).next()?;
    let head = if line.len() == before.len() {
        line.strip_prefix('\u{feff}').unwrap_or(line)
    } else {
        line
    };
    if !head.trim_start_matches([' ', '\t']).starts_with('#') {
        return None;
    }
    let end = before.len() + data[before.len()..].find(['\n', '\r'])?;
    let last = data.floor_char_boundary((end + 512).min(data.len()));
    let next = data[end..last].trim_start_matches(whitespace);
    next.starts_with('#').then_some(last - next.len())
}

fn separate(text: &mut String, i: usize) {
    let n = text[i..]
        .bytes()
        .take_while(|b| matches!(b, b' ' | b'\t'))
        .count();
    text.replace_range(i..i + n, &" ".repeat(n));
}

pub(super) fn normalize<'a>(data: &'a str, budget: &serde_saphyr::Budget) -> Result<Cow<'a, str>> {
    if !data.contains('\t') || tabs(data).next().is_none() {
        return Ok(data.into());
    }
    // Granit can reject a flow separator before reporting its context.
    // Discover spans with byte-aligned spaces, then change only separators.
    let mut probe = data.to_owned();
    for (_, i) in tabs(data) {
        separate(&mut probe, i);
    }
    let mut lines = tabs(data).peekable();
    let mut output = Cow::Borrowed(data);
    let mut flow = 0usize;
    let mut blocks = Vec::new();
    let mut plain = None;
    let mut comment = 0;
    let mut started = false;
    let mut remaining = None;
    let scanner = Scanner::with_options(StrInput::new(&probe), options());
    for item in scanner.take(budget.max_events.saturating_mul(4)) {
        let Ok(token) = item else { break };
        let (span, kind) = token.into_parts();
        let Some(range) = span.byte_range() else {
            continue;
        };
        // The Go scanner fetches two tokens ahead, even at a document boundary.
        if let Some(n) = &mut remaining {
            if *n == 0 {
                break;
            }
            *n -= 1;
        } else {
            match kind {
                T::DocumentEnd { .. } => remaining = Some(2),
                T::DocumentStart { .. } if started => remaining = Some(2),
                T::StreamStart { .. } | T::VersionDirective { .. } | T::TagDirective { .. } => (),
                _ => started = true,
            }
        }
        let minimum = blocks.last().copied().unwrap_or_default();
        while let Some((start, i)) = lines.next_if(|&(_, i)| i < range.start) {
            // A plain scalar consumes trailing blanks before the scanner
            // sees a comment or flow delimiter. Don't rescan previous lines.
            let continuation = plain.is_some_and(|end: usize| {
                end <= start
                    && data[end..start]
                        .trim_matches([' ', '\t', '\r', '\n'])
                        .is_empty()
            });
            plain = continuation.then_some(i);
            if continuation {
                ensure!(i - start >= minimum, "tab in YAML plain indentation");
            } else if flow > 0 {
                separate(output.to_mut(), i);
            } else if i >= comment {
                comment = comment_end(data, start)
                    .ok_or_else(|| anyhow::anyhow!("tab in YAML indentation"))?;
                ensure!(i < comment, "tab in YAML indentation");
            }
        }
        plain = None;
        match kind {
            T::BlockMappingStart { .. } | T::BlockSequenceStart { .. } => {
                blocks.push(span.start.col() + 1)
            }
            T::BlockEnd { .. } => {
                blocks.pop();
            }
            T::FlowSequenceStart { .. } | T::FlowMappingStart { .. } => flow += 1,
            T::FlowSequenceEnd { .. } | T::FlowMappingEnd { .. } => flow = flow.saturating_sub(1),
            T::Scalar { style, .. } => {
                let unquoted = matches!(style, ScalarStyle::Plain { .. });
                while let Some((start, i)) = lines.next_if(|&(_, i)| i < range.end) {
                    ensure!(
                        !unquoted || i - start >= minimum,
                        "tab in YAML plain indentation"
                    );
                }
                plain = unquoted.then_some(range.end);
            }
            _ => (),
        }
        ensure!(
            flow + blocks.len() <= budget.max_depth,
            "YAML nesting too deep"
        );
        if lines.peek().is_none() {
            break;
        }
    }
    Ok(output)
}

//! Compatibility for files containing two consecutive encoding marks.
//! Go's reader consumes the first. The scanner checks the start of the
//! decoded buffer instead of its current offset at each column-zero token.
use super::{ScalarStyle, StrInput, options};
use anyhow::{Result, ensure};
use serde_saphyr::granit_parser::{ErrorKind, Scanner, TokenType};

#[derive(Clone, Copy, Default, PartialEq)]
enum Kind {
    #[default]
    Separator,
    Plain,
    Block,
    CollectionEnd,
    Literal,
}

fn contexts(body: &str, end: usize) -> Vec<Kind> {
    let mut kinds = vec![Kind::Separator; end];
    // A token may extend beyond the first read, especially quoted text.
    // Keep byte offsets stable when recognizing the YAML 1.1 separators.
    let lf;
    let input = if body.contains(['\u{85}', '\u{2028}', '\u{2029}']) {
        lf = body
            .replace('\u{85}', " \n")
            .replace(['\u{2028}', '\u{2029}'], "  \n");
        &lf
    } else {
        body
    };
    // A leading tab may stop the scanner before it reports the
    // preceding plain scalar. Determine spans on a space-valued probe.
    let masked;
    let input = if input[..end].contains('\t') {
        masked = input.replace('\t', " ");
        masked.as_str()
    } else {
        input
    };
    // The second BOM occupies one column in Go. Preserve it when
    // determining the required indentation of the first block.
    let probe = format!(" {input}");
    let mut flow = 0usize;
    let mut previous = 0;
    for item in Scanner::with_options(StrInput::new(&probe), options()) {
        let token = match item {
            Ok(token) => token,
            Err(e) => {
                // Even on an indentation error Go has consumed the
                // leading breaks. Never turn them into extra indentation.
                if matches!(e.kind(), ErrorKind::InvalidBlockScalarIndent)
                    && let Some(pos) = e.marker().byte_offset()
                {
                    let until = pos.saturating_sub(1).min(end);
                    if previous < until {
                        kinds[previous..until].fill(Kind::Block);
                    }
                }
                break;
            }
        };
        let (span, kind) = token.into_parts();
        let Some(mut range) = span.byte_range() else {
            continue;
        };
        range.start = range.start.saturating_sub(1);
        range.end = range.end.saturating_sub(1);
        if range.start >= end {
            // A long header or leading blank lines can span a refill,
            // even though the content itself starts in the next buffer.
            if matches!(
                kind,
                TokenType::Scalar {
                    style: ScalarStyle::Literal { .. } | ScalarStyle::Folded { .. },
                    ..
                }
            ) {
                kinds[previous..].fill(Kind::Block);
            }
            break;
        }
        range.end = range.end.min(end);
        let lower = previous;
        previous = range.end;
        match kind {
            TokenType::FlowMappingStart { .. } | TokenType::FlowSequenceStart { .. } => flow += 1,
            TokenType::FlowMappingEnd { .. } | TokenType::FlowSequenceEnd { .. } => {
                flow = flow.saturating_sub(1);
                if range.start < end {
                    kinds[range.start] = Kind::CollectionEnd;
                }
            }
            TokenType::Scalar { style, .. } => {
                // A line break inside a flow plain scalar or a quoted
                // scalar is consumed without a column-zero token scan.
                let context = match style {
                    ScalarStyle::Plain { .. } if flow == 0 => Kind::Plain,
                    ScalarStyle::Literal { .. } | ScalarStyle::Folded { .. } => Kind::Block,
                    _ => Kind::Literal,
                };
                if context == Kind::Literal && !range.is_empty() {
                    range.start += 1;
                }
                if context == Kind::Block {
                    // Nonempty block spans begin after the header and
                    // any leading blank lines, all consumed as one token.
                    range.start = range.start.min(lower);
                }
                kinds[range].fill(context);
            }
            _ => (),
        }
    }
    kinds
}

pub(super) fn duplicate(body: &str, utf16: bool) -> Result<String> {
    // The reference reads 512 raw bytes at a time, including the prefix.
    let mut bytes = if utf16 { 4 } else { 6 };
    let mut end = 0;
    for c in body.chars() {
        bytes += if utf16 {
            2 * c.len_utf16()
        } else {
            c.len_utf8()
        };
        if bytes > 512 {
            break;
        }
        ensure!(
            matches!(c, '\t' | '\n' | '\r' | '\u{85}')
                || !(c.is_control() || matches!(c, '\u{fffe}' | '\u{ffff}')),
            "invalid YAML source character"
        );
        end += c.len_utf8();
    }
    let prefix = &body[..end];
    let kinds = contexts(body, end);
    let mut out = String::with_capacity(body.len() + 1);
    // skip() advances the column even for the second mark.
    out.push(' ');
    let mut line_start = false;
    let mut prior = Kind::Separator;
    let mut comment = body.trim_start_matches([' ', '\t']).starts_with('#');
    for (i, c) in prefix.char_indices() {
        let line = matches!(c, '\n' | '\r' | '\u{85}' | '\u{2028}' | '\u{2029}');
        let crlf = c == '\n' && prefix[..i].ends_with('\r');
        let scalar = matches!(prior, Kind::Plain | Kind::Block);
        let refill = prior == Kind::CollectionEnd && bytes >= 512 && i + c.len_utf8() == end;
        // Go groups adjacent comment-only lines before resuming scanning.
        let grouped = line_start
            && comment
            && prefix[i..]
                .trim_start_matches([' ', '\t', '\r', '\n'])
                .starts_with('#');
        if line_start
            && !crlf
            && !grouped
            && !refill
            && kinds[i] != Kind::Literal
            && (!line || !scalar)
        {
            let rest = &body[i + c.len_utf8()..];
            ensure!(!(scalar && c == '\t'), "tab in YAML indentation");
            ensure!(
                !rest
                    .strip_prefix(':')
                    .is_some_and(|s| s.is_empty() || s.starts_with([' ', '\t', '\r', '\n'])),
                "missing YAML key"
            );
            // Once a block scalar or plain value has ended it cannot
            // absorb newly exposed, more deeply indented text.
            let content = rest.trim_start_matches([' ', '\t']);
            if scalar && c != ' ' && content.len() != rest.len() && !content.is_empty() {
                ensure!(
                    content.starts_with(['#', '\r', '\n']),
                    "unexpected YAML continuation"
                );
            }
            out.push(' ');
            let offset = body.len() - content.len();
            comment = content.starts_with('#') && kinds.get(offset) != Some(&Kind::Block);
            line_start = false;
        } else {
            out.push(c);
            line_start = line;
        }
        if !line && !matches!(c, ' ' | '\t') {
            prior = if comment { Kind::Separator } else { kinds[i] };
        }
    }
    out.push_str(&body[end..]);
    Ok(out)
}

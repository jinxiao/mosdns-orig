use super::{Span, StrInput, options};
use anyhow::{Context, Result, ensure};
use serde_saphyr::granit_parser::{Scanner, TokenType};

fn token_start(mut data: &str) -> &str {
    loop {
        data = data.trim_start_matches([' ', '\t', '\r', '\n']);
        if !data.starts_with('#') {
            return data;
        }
        data = data.split_once(['\r', '\n']).map_or("", |(_, rest)| rest);
    }
}

const SPACE: [char; 4] = [' ', '\t', '\r', '\n'];

// go-yaml accepts square brackets in tag URIs. Its percent decoder
// checks the byte sequence width and the form of continuation bytes.
fn valid_uri(uri: &str) -> bool {
    let mut bytes = uri.bytes();
    let mut pending = 0;
    while let Some(b) = bytes.next() {
        if b != b'%' {
            if pending != 0 || !(b.is_ascii_alphanumeric() || b"_-;/?:@&=+$,.!~*'()[]".contains(&b))
            {
                return false;
            }
            continue;
        }
        let mut hex = || bytes.next().and_then(|c| char::from(c).to_digit(16));
        let (Some(high), Some(low)) = (hex(), hex()) else {
            return false;
        };
        pending = match (pending, high * 16 + low) {
            (0, 0..=127) => 0,
            (0, 192..=223) => 1,
            (0, 224..=239) => 2,
            (0, 240..=247) => 3,
            (1.., 128..=191) => pending - 1,
            _ => return false,
        };
    }
    pending == 0
}

fn property(text: &str) -> Result<Option<&str>> {
    if let Some(name) = text.strip_prefix(['*', '&']) {
        let rest =
            name.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'));
        ensure!(
            rest.len() < name.len()
                && (rest.is_empty()
                    || rest.starts_with([
                        ' ', '\t', '\n', '\r', '?', ':', ',', ']', '}', '%', '@', '`'
                    ])),
            "invalid YAML anchor"
        );
        return Ok(Some(rest));
    }
    if text.starts_with('!') {
        let n = text.find(SPACE).unwrap_or(text.len());
        let (tag, rest) = text.split_at(n);
        let uri = if let Some(body) = tag.strip_prefix("!<") {
            body.strip_suffix('>')
                .filter(|s| !s.is_empty())
                .context("invalid YAML tag")?
        } else {
            let body = &tag[1..];
            if let Some(handle) = body.strip_suffix('!') {
                ensure!(
                    !handle
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
                    "missing YAML tag suffix"
                );
            }
            body
        };
        ensure!(valid_uri(uri), "invalid YAML tag URI");
        return Ok(Some(rest));
    }
    Ok(None)
}

// While deciding whether a collection is a key, Granit may read to its
// closing bracket. Check just the final lookahead token in this case.
fn last_token(text: &str, flow: bool) -> Result<()> {
    let first = token_start(text);
    ensure!(!first.starts_with(['@', '`']), "invalid YAML token");
    let skipped = &text[..text.len() - first.len()];
    if first.starts_with('%') {
        ensure!(skipped.ends_with(['\r', '\n']), "misplaced YAML directive");
    }
    if !flow
        && !skipped.contains(['\r', '\n'])
        && first
            .strip_prefix(['-', '?'])
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(SPACE))
    {
        anyhow::bail!("misplaced YAML block indicator");
    }
    if first.starts_with(['%', '|', '>']) {
        ensure!(!flow || first.starts_with('%'), "invalid YAML flow token");
        let line = first.split(['\r', '\n']).next().unwrap_or_default();
        let mut scanner = Scanner::with_options(StrInput::new(line), options());
        let token = scanner
            .nth(1)
            .context("missing YAML token")?
            .map_err(|_| anyhow::anyhow!("invalid YAML token"))?;
        ensure!(
            !matches!(token.token_type(), TokenType::ReservedDirective { .. }),
            "invalid YAML directive"
        );
        return Ok(());
    }
    if first.starts_with(['"', '\'']) {
        // Limit the scanner to the quoted token. A comma, closing bracket,
        // or invalid next token cannot affect its validity.
        let mut chars = first.char_indices().peekable();
        let (_, quote) = chars.next().context("missing YAML quote")?;
        while let Some((i, c)) = chars.next() {
            if c == '\\' && quote == '"' {
                chars.next();
            } else if c == quote {
                if c == '\'' && chars.next_if(|(_, next)| *next == '\'').is_some() {
                    continue;
                }
                let mut scanner = Scanner::with_options(StrInput::new(&first[..=i]), options());
                ensure!(
                    matches!(scanner.nth(1), Some(Ok(_))),
                    "invalid quoted YAML token"
                );
                return Ok(());
            }
        }
        anyhow::bail!("unterminated quoted YAML token");
    }
    property(first)?;
    Ok(())
}

// Go keeps two extra tokens queued for comment association. Do not
// deserialize later documents or interpret their aliases and values.
pub(super) fn check(data: &str, span: Span) -> Result<usize> {
    let range = span
        .byte_range()
        .context("missing YAML document boundary")?;
    // Empty documents can end just before whitespace preceding a marker.
    let tail = token_start(&data[range.start..]);
    if tail.starts_with("---") || tail.starts_with("...") {
        let first = token_start(&tail[3..]);
        if let Some(body) = first.strip_prefix(['[', '{']) {
            last_token(body, true)?;
        } else if let Some(rest) = first.strip_prefix([']', '}']) {
            last_token(rest, false)?;
        } else if let Some(rest) = property(first)? {
            last_token(rest, false)?;
        } else if (first.starts_with("---") || first.starts_with("..."))
            && tail[..tail.len() - first.len()].ends_with(['\r', '\n'])
            && (first.len() == 3 || first[3..].starts_with(SPACE))
        {
            last_token(&first[3..], false)?;
        } else {
            let scanner = Scanner::with_options(StrInput::new(tail), options());
            // Skip stream start, then check the marker and two following tokens.
            for token in scanner.skip(1).take(3) {
                let token =
                    token.map_err(|_| anyhow::anyhow!("invalid YAML at document boundary"))?;
                ensure!(
                    !matches!(token.token_type(), TokenType::ReservedDirective { .. }),
                    "unknown YAML directive"
                );
            }
        }
    }
    Ok(range.end)
}

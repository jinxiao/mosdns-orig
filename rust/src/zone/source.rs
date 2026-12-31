//! Normalize Go zone syntax before handing complete records to the parser.
//! Normalize TTL fields and records missing a native text scanner.
mod names;
use super::{Builders, Zone};
use anyhow::{Context, Result, bail, ensure};
use domain::zonefile::inplace::Zonefile;
use std::io::BufRead;

fn ttl(token: &str) -> Result<u32> {
    let mut total = 0u32;
    let mut part = 0u32;
    for c in token.bytes() {
        if c.is_ascii_digit() {
            part = part
                .checked_mul(10)
                .and_then(|v| v.checked_add((c - b'0') as u32))
                .context("TTL overflow")?;
        } else {
            let scale = match c.to_ascii_lowercase() {
                b'w' => 604800,
                b'd' => 86400,
                b'h' => 3600,
                b'm' => 60,
                b's' => 1,
                _ => bail!("invalid TTL"),
            };
            total = total
                .checked_add(part.checked_mul(scale).context("TTL overflow")?)
                .context("TTL overflow")?;
            part = 0;
        }
    }
    total.checked_add(part).context("TTL overflow")
}

fn expand(template: &str, n: i64) -> Result<String> {
    let mut output = String::new();
    let mut chars = template.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' && matches!(chars.peek(), Some('$' | '\\')) {
            output.push(chars.next().unwrap());
        } else if c != '$' || chars.next_if_eq(&'$').is_some() {
            output.push(c);
        } else if chars.next_if_eq(&'{').is_some() {
            let mut spec = String::new();
            loop {
                let next = chars.next().context("unterminated modifier")?;
                if next == '}' {
                    break;
                }
                spec.push(next);
            }
            let mut args = spec.split(',');
            let offset = args.next().unwrap().parse::<i64>()?;
            let width = usize::from(args.next().unwrap_or("0").parse::<u8>()?);
            let base = args.next().unwrap_or("d");
            ensure!(args.next().is_none(), "invalid modifier");
            let value = n.checked_add(offset).context("offset overflow")?;
            ensure!((0..=i64::from(i32::MAX)).contains(&value), "invalid offset");
            output.push_str(&match base {
                "d" => format!("{value:0width$}"),
                "o" => format!("{value:0width$o}"),
                "x" => format!("{value:0width$x}"),
                "X" => format!("{value:0width$X}"),
                _ => bail!("invalid modifier base"),
            });
        } else {
            output.push_str(&n.to_string());
        }
    }
    Ok(output)
}

fn range(s: &str) -> Result<impl Iterator<Item = i64>> {
    let (range, step) = s.split_once('/').unwrap_or((s, "1"));
    let (first, last) = range.split_once('-').context("invalid range")?;
    let (a, b, step) = (
        first.parse::<i64>()?,
        last.parse::<i64>()?,
        step.parse::<i64>()?,
    );
    ensure!(
        a >= 0 && b >= a && step > 0 && (b - a) / step <= 65535,
        "invalid range"
    );
    Ok((0..=(b - a) / step).map(move |i| a + i * step))
}

// Scan unquoted header fields and SOA names. Escaped spaces and
// parentheses belong to their names. Stop before any other record data.
pub(super) fn next_field<'a>(input: &mut &'a str) -> Option<&'a str> {
    let separator = |c: char| c.is_ascii_whitespace() || matches!(c, '(' | ')');
    let token = input.trim_start_matches(separator);
    if token.is_empty() {
        return None;
    }
    let mut chars = token.char_indices();
    let mut quoted = false;
    while let Some((i, c)) = chars.next() {
        if c == '\\' {
            chars.next();
        } else if c == '"' {
            quoted = !quoted;
        } else if !quoted && separator(c) {
            *input = &token[i..];
            return Some(&token[..i]);
        }
    }
    *input = "";
    Some(token)
}

// Go accepts raw UTF-8 bytes in names. The zone scanner requires
// decimal escapes for non-ASCII octets and accepts some invalid names.
pub(super) fn scanner_name(name: &str) -> Result<std::borrow::Cow<'_, str>> {
    use std::{borrow::Cow, fmt::Write};
    check_labels(name)?;
    if name.is_ascii() && !name.contains('"') {
        return Ok(Cow::Borrowed(name));
    }
    let mut out = String::with_capacity(name.len());
    let mut escaped = false;
    for byte in name.bytes() {
        if byte.is_ascii() {
            ensure!(byte != b'"' || escaped, "quoted domain name");
            out.push(char::from(byte));
            escaped = byte == b'\\' && !escaped;
        } else {
            if !escaped {
                out.push('\\');
            }
            write!(out, "{byte:03}")?;
            escaped = false;
        }
    }
    Ok(Cow::Owned(out))
}

// Use the same presentation scanner for known numeric types. Keep the
// original token for offsets and for explicit RFC 3597 data.
fn presentation_kind(field: &str) -> &str {
    if field
        .get(..4)
        .is_some_and(|s| s.eq_ignore_ascii_case("TYPE"))
        && field[4..].bytes().all(|b| b.is_ascii_digit())
        && let Ok(code) = field[4..].parse::<u16>()
        && let Some(name) = crate::wire::type_mnemonic(code)
    {
        return name;
    }
    field
}

// The zone scanner expands @ in owner names, but not in RDATA. Replace
// only complete, unescaped name fields. Leave quoted text and raw data alone.
fn expand_origin<'a>(line: &'a str, parser: &Zonefile) -> Result<std::borrow::Cow<'a, str>> {
    use std::{borrow::Cow, fmt::Write};
    let mut rest = line;
    if line.starts_with('$')
        || line.is_ascii() && !line.contains(['@', '"']) && !line.contains("..")
    {
        return Ok(Cow::Borrowed(line));
    }
    if !line.starts_with(char::is_whitespace) {
        next_field(&mut rest);
    }
    let (first, last) = loop {
        let Some(field) = next_field(&mut rest) else {
            return Ok(Cow::Borrowed(line));
        };
        if is_ttl(field) || is_class(field) {
            continue;
        }
        break match presentation_kind(field).to_ascii_uppercase().as_str() {
            "NS" | "MD" | "MF" | "CNAME" | "MB" | "MG" | "MR" | "PTR" | "DNAME" | "NSEC" => (0, 0),
            "MINFO" | "RP" | "SOA" => (0, 1),
            "MX" | "SVCB" | "HTTPS" => (1, 1),
            "SRV" => (3, 3),
            "IPSECKEY" => {
                // Only gateway type 3 holds a DNS name. Type 0 requires
                // a literal dot, even if the current origin is the root.
                let mut fields = rest;
                next_field(&mut fields);
                if next_field(&mut fields).and_then(|s| s.parse::<u8>().ok()) != Some(3) {
                    return Ok(Cow::Borrowed(line));
                }
                (3, 3)
            }
            "NAPTR" => (5, 5),
            "SIG" | "RRSIG" => (7, 7),
            _ => return Ok(Cow::Borrowed(line)),
        };
    };
    let mut out = String::new();
    let mut start = 0;
    for i in 0..=last {
        let Some(value) = next_field(&mut rest) else {
            break;
        };
        if i == 0 && value == r"\#" {
            break;
        }
        if i < first {
            continue;
        }
        let end = line.len() - rest.len();
        if value != "@" {
            if let Cow::Owned(name) = scanner_name(value)? {
                out.push_str(&line[start..end - value.len()]);
                out.push_str(&name);
                start = end;
            }
            continue;
        }
        let origin = parser.origin().context("missing DNS origin")?;
        out.push_str(&line[start..end - 1]);
        // Reinsert as a literal absolute name. Numeric escapes keep dots,
        // semicolons and other zone syntax inside their original labels.
        let mut name = origin.as_slice();
        if name == [0] {
            out.push('.');
        }
        while name[0] != 0 {
            let len = usize::from(name[0]);
            for byte in &name[1..=len] {
                write!(out, "\\{byte:03}")?;
            }
            out.push('.');
            name = &name[len + 1..];
        }
        start = end;
    }
    if start == 0 {
        return Ok(Cow::Borrowed(line));
    }
    out.push_str(&line[start..]);
    Ok(Cow::Owned(out))
}

// Save only the letter positions that differ from wire presentation.
// Hex defaults to lowercase, while the NSEC3 owner hash uses uppercase.
fn case_mask(digits: &str, base32: bool) -> Option<super::Spelling> {
    let mut mask = Vec::new();
    for (i, digit) in digits
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .enumerate()
    {
        let changed = if base32 {
            // The wire length of an NSEC3 owner hash is one octet.
            if i >= 408 || !matches!(digit, b'0'..=b'9' | b'A'..=b'V' | b'a'..=b'v') {
                return None;
            }
            digit.is_ascii_lowercase()
        } else {
            if !digit.is_ascii_hexdigit() || i >= 2 * usize::from(u16::MAX) {
                return None;
            }
            digit.is_ascii_uppercase()
        };
        if changed {
            mask.resize(i / 8 + 1, 0);
            mask[i / 8] |= 1 << (i % 8);
        }
    }
    (!mask.is_empty()).then(|| super::Spelling::CaseMask(mask.into_boxed_slice()))
}

// Go keeps zone tokens in their original spelling. Compute the difference
// from the packed length once, including zero for unescaped UTF-8. RFC 3597
// data, like upstream data, is unpacked from wire instead.
fn string_spelling(kind: &str, mut fields: &str) -> Option<super::Spelling> {
    if ["TLSA", "SMIMEA", "ZONEMD"]
        .iter()
        .any(|s| kind.eq_ignore_ascii_case(s))
    {
        if next_field(&mut fields)? == r"\#" {
            return None;
        }
        next_field(&mut fields)?;
        next_field(&mut fields)?;
        return case_mask(fields, false);
    }
    if kind.eq_ignore_ascii_case("HIP") || kind.eq_ignore_ascii_case("NSEC3") {
        if next_field(&mut fields)? == r"\#" {
            return None;
        }
        let base32 = kind.eq_ignore_ascii_case("NSEC3");
        if base32 {
            // Flags, iterations and salt follow the hash algorithm.
            for _ in 0..3 {
                next_field(&mut fields)?;
            }
        }
        return case_mask(next_field(&mut fields)?, base32);
    }
    if kind.eq_ignore_ascii_case("SVCB") || kind.eq_ignore_ascii_case("HTTPS") {
        return super::extra::binding_order(fields);
    }
    if !fields
        .bytes()
        .any(|b| b == b'\\' || !(32..=126).contains(&b))
    {
        return None;
    }
    let (skip, take) = match kind.to_ascii_uppercase().as_str() {
        "TXT" | "NINFO" | "SPF" | "AVC" | "RESINFO" | "ISDN" | "HINFO" => (0, usize::MAX),
        "UINFO" => (0, 1),
        "GPOS" => (0, 3),
        "NAPTR" => (2, 3),
        _ => return None,
    };
    let mut peek = fields;
    if next_field(&mut peek) == Some(r"\#") {
        return None;
    }
    let mut extra = 0;
    for token in std::iter::from_fn(|| next_field(&mut fields))
        .skip(skip)
        .take(take)
    {
        if kind.eq_ignore_ascii_case("UINFO") {
            // UINFO discards even later chunks of the first token.
            let raw = token
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .unwrap_or(token);
            let mut rest = raw.as_bytes();
            let n = std::iter::from_fn(|| crate::wire::next_octet(&mut rest))
                .take(255)
                .count();
            extra = raw.len() - rest.len() - n;
        } else {
            extra += token.len() - crate::wire::escaped_octets(token.as_bytes()).count();
        }
    }
    Some(super::Spelling::StringOverhead(extra))
}

// Keep physical breaks in the source for string_spelling. Only escape
// them at the scanner boundary, reusing an unmatched backslash if present.
pub(super) fn escape_breaks(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut start = 0;
    for (i, c) in input.match_indices(['\r', '\n']) {
        let prefix = &input[start..i];
        out.push_str(prefix);
        if (prefix.len() - prefix.trim_end_matches('\\').len()).is_multiple_of(2) {
            out.push('\\');
        }
        out.push_str(if c == "\r" { "013" } else { "010" });
        start = i + 1;
    }
    out.push_str(&input[start..]);
    out
}

// The scanner accepts an empty label as the root even in the middle
// of a name. Go only accepts the root by itself or after a real label.
fn check_labels(owner: &str) -> Result<()> {
    if owner == "." || !owner.starts_with('.') && !owner.contains("..") {
        return Ok(());
    }
    let mut bytes = owner.bytes();
    let mut empty = true;
    while let Some(c) = bytes.next() {
        if c == b'\\' {
            bytes.next();
        }
        ensure!(c != b'.' || !empty, "empty owner label");
        empty = c == b'.';
    }
    Ok(())
}

// Some units may have an implicit zero multiplier. Type and class
// mnemonics made entirely of units are classified before TTLs.
pub(super) fn is_ttl(field: &str) -> bool {
    field.as_bytes()[0].is_ascii_digit()
        || matches!(
            field.as_bytes()[0].to_ascii_lowercase(),
            b'w' | b'd' | b'h' | b'm' | b's'
        ) && !["DS", "MD", "HS"]
            .iter()
            .any(|s| field.eq_ignore_ascii_case(s))
            && ttl(field).is_ok()
}

pub(super) fn is_class(field: &str) -> bool {
    ["IN", "CH", "HS", "CS", "NONE", "ANY"]
        .iter()
        .any(|name| field.eq_ignore_ascii_case(name))
        || field
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case("CLASS"))
            && field[5..].bytes().all(|c| c.is_ascii_digit())
            && field[5..].parse::<u16>().is_ok()
}

// At EOF Go can finish between header fields, before any record type.
// A token followed by whitespace is classified by the lexer. The last
// token without a separator is always text, so it can only be a TTL.
fn incomplete_header(line: &str, parser: &Zonefile) -> Result<bool> {
    if line.starts_with('$') || line.contains(['\x0b', '\x0c']) {
        return Ok(false);
    }
    let mut input = line;
    let mut owner = None;
    if !line.starts_with([' ', '\t']) {
        owner = next_field(&mut input);
        if input.is_empty() {
            return Ok(!line.is_empty() && ttl(line).is_ok());
        }
    }
    let (mut saw_ttl, mut saw_class) = (false, false);
    // ANY also sets the Go lexer's type flag. Subsequent tokens are text.
    let mut after_any = false;
    while let Some(field) = next_field(&mut input) {
        let classify = !input.is_empty() && !after_any;
        if classify && is_class(field) {
            if saw_class {
                return Ok(false);
            }
            saw_class = true;
            after_any = field.eq_ignore_ascii_case("ANY");
        } else if !saw_ttl && ttl(field).is_ok() {
            // MD and DS also happen to consist entirely of TTL units.
            if classify && (field.eq_ignore_ascii_case("MD") || field.eq_ignore_ascii_case("DS")) {
                return Ok(false);
            }
            saw_ttl = true;
        } else {
            return Ok(false);
        }
    }
    if let Some(owner) = owner {
        check_labels(owner)?;
        super::extra::validate_owner(parser, owner)?;
    }
    Ok(true)
}

fn header(line: &str, parser: &mut Zonefile) -> Result<(usize, Option<super::Spelling>)> {
    let original = line.len() + 1;
    let expanded = expand_origin(line, parser)?;
    let line = expanded.as_ref();
    let mut length = line.len() + 1;
    let mut input = line;
    let mut written = 0;
    let mut normalize = |field: &str, remaining: usize, class: bool| -> Result<()> {
        if !field.bytes().all(|b| b.is_ascii_digit()) {
            let end = line.len() - remaining;
            parser.extend_from_slice(&line.as_bytes()[written..end - field.len()]);
            let normalized = if class {
                "CLASS2".to_owned()
            } else {
                ttl(field)?.to_string()
            };
            length = length - field.len() + normalized.len();
            parser.extend_from_slice(normalized.as_bytes());
            written = end;
        }
        Ok(())
    };
    let mut soa = false;
    let mut extra = None;
    if !line.starts_with(char::is_whitespace)
        && let Some(owner) = next_field(&mut input)
        && !line.starts_with('$')
    {
        check_labels(owner)?;
    }
    if line.starts_with('$') {
        if line
            .split_ascii_whitespace()
            .next()
            .is_some_and(|f| f.eq_ignore_ascii_case("$TTL"))
            && let Some(field) = next_field(&mut input)
        {
            normalize(field, input.len(), false)?;
        }
    } else {
        while let Some(field) = next_field(&mut input) {
            if field.eq_ignore_ascii_case("CS") {
                normalize(field, input.len(), true)?;
            } else if is_ttl(field) {
                normalize(field, input.len(), false)?;
            } else if !is_class(field) {
                if presentation_kind(field).eq_ignore_ascii_case("SOA") {
                    soa = true;
                } else {
                    extra = Some((field, input));
                }
                break;
            }
        }
    }
    if soa {
        for index in 0..7 {
            let Some(field) = next_field(&mut input) else {
                break;
            };
            if index == 0 && field == r"\#" {
                break;
            }
            if index >= 3 {
                normalize(field, input.len(), false)?;
            }
        }
    }
    let mut spelling =
        extra.and_then(|(kind, fields)| string_spelling(presentation_kind(kind), fields));
    if let Some((kind, fields)) = extra
        && let Some(super::extra::Encoded {
            text,
            spelling: saved,
        }) = super::extra::encode(parser, presentation_kind(kind), fields)?
    {
        spelling = saved.or(spelling);
        let pos = line.len() - fields.len() - kind.len();
        parser.extend_from_slice(&line.as_bytes()[written..pos]);
        length = length - fields.len() - kind.len() + text.len();
        parser.extend_from_slice(text.as_bytes());
    } else if line[written..].contains(['\r', '\n']) {
        let escaped = escape_breaks(&line[written..]);
        length += escaped.len() - line[written..].len();
        parser.extend_from_slice(escaped.as_bytes());
    } else {
        parser.extend_from_slice(&line.as_bytes()[written..]);
    }
    parser.extend_from_slice(b"\n");
    Ok((length.max(original), spelling))
}

#[derive(Default)]
struct LogicalLine {
    data: String,
    quoted: bool,
    depth: usize,
    // EOF has a pending comment token even after a continuation. A
    // physical LF classifies the final field using only its own line.
    commented: bool,
    trailing_comment: bool,
}

impl LogicalLine {
    fn append(&mut self, line: &str) -> Result<bool> {
        self.trailing_comment = false;
        let mut chars = line.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => {
                    self.data.push(c);
                    if let Some(next) = chars.next()
                        && (self.quoted || next != '\r')
                    {
                        self.data.push(next);
                    }
                    continue;
                }
                '"' => self.quoted = !self.quoted,
                ';' if !self.quoted => {
                    self.commented = true;
                    self.trailing_comment = true;
                    // The comment ends the preceding token even if its
                    // newline is inside parentheses.
                    if self.depth != 0 {
                        self.data.push(' ');
                    }
                    break;
                }
                '\r' if !self.quoted => continue,
                '(' if !self.quoted => {
                    self.depth += 1;
                    continue;
                }
                ')' if !self.quoted => {
                    self.depth = self
                        .depth
                        .checked_sub(1)
                        .context("unmatched zone parenthesis")?;
                    continue;
                }
                _ => (),
            }
            self.data.push(c);
        }
        if self.quoted {
            self.data.push('\n');
        }
        // A newline inside parentheses is ignored, not a token boundary.
        Ok(!self.quoted && self.depth == 0)
    }
}

fn zonefile() -> Zonefile {
    let mut parser = Zonefile::new().allow_invalid();
    parser.set_default_class(domain::base::iana::Class::IN);
    parser
}

pub(super) fn parse(mut input: impl BufRead, zone: &mut Builders) -> Result<()> {
    let mut parser = zonefile();
    let mut record = LogicalLine::default();
    let mut generated = 0usize;
    let mut names = names::Names::new();
    let mut raw = String::new();
    loop {
        raw.clear();
        if input.read_line(&mut raw)? == 0 {
            break;
        }
        let terminated = raw.ends_with('\n');
        if terminated {
            raw.pop();
        }
        if !record.append(&raw)? {
            continue;
        }
        let line = &record.data;
        // $TTL requires a plain token. At a separator DS and MD are
        // record types, and HS before a blank is a class. A comment or
        // EOF directly after the same letters leaves them as TTL units.
        if line.starts_with('$') {
            let mut fields = line.as_str();
            if next_field(&mut fields).is_some_and(|key| key.eq_ignore_ascii_case("$TTL"))
                && let Some(field) = next_field(&mut fields)
            {
                let blank = !fields.is_empty();
                if blank || (terminated && !record.trailing_comment) {
                    ensure!(
                        !(field.eq_ignore_ascii_case("DS")
                            || field.eq_ignore_ascii_case("MD")
                            || blank && field.eq_ignore_ascii_case("HS")),
                        "expected TTL units"
                    );
                }
            }
        }
        if line.starts_with('$') {
            let mut fields = line.as_str();
            if next_field(&mut fields).is_some_and(|key| key.eq_ignore_ascii_case("$ORIGIN"))
                && let Some(field) = next_field(&mut fields)
            {
                let blank = !fields.is_empty();
                let lf = terminated && !record.trailing_comment;
                let numeric = field
                    .get(..4)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("TYPE"));
                // At a blank the lexer also tries to parse every
                // TYPE/CLASS prefix as a number, including invalid ones.
                let class_prefix = field
                    .get(..5)
                    .is_some_and(|p| p.eq_ignore_ascii_case("CLASS"));
                let reserved = if blank {
                    numeric
                        || class_prefix
                        || is_class(field)
                        || super::empty::type_code(field).is_some()
                } else {
                    lf && !numeric && super::empty::type_code(field).is_some()
                };
                ensure!(!reserved, "expected origin name");
            }
        }
        if !terminated && !record.commented && incomplete_header(line, &parser)? {
            break;
        }
        if line.starts_with('$')
            && line
                .split_ascii_whitespace()
                .next()
                .is_some_and(|s| s.eq_ignore_ascii_case("$GENERATE"))
        {
            // A nested generator inherits the current origin, but has its
            // own default TTL and does not change the parent's last owner.
            Zone::load(zone, &mut parser, None)?;
            let mut child = zonefile();
            let mut child_names = names.child();
            if let Ok(origin) = parser.origin() {
                child.set_origin(origin);
            }
            let rest = line
                .trim_start()
                .split_once(char::is_whitespace)
                .context("missing range")?
                .1
                .trim_start();
            let (spec, template) = rest
                .split_once(char::is_whitespace)
                .context("missing template")?;
            for n in range(spec)? {
                let rr = expand(template.trim_start(), n)?;
                let (rr, keep) = child_names.prepare(&rr)?;
                if !keep || child_names.lookup.is_some() {
                    Zone::load(zone, &mut child, None)?;
                }
                // Charge the larger representation. In particular sparse
                // CSYNC bitmaps can be much larger than the input tokens.
                let (size, spelling) = header(&rr, &mut child)?;
                generated = generated.saturating_add(size);
                ensure!(generated <= 64 << 20, "$GENERATE exceeds 64 MiB");
                if !keep {
                    Zone::load(&mut Builders::new(), &mut child, spelling)?;
                } else if spelling.is_some() || child_names.lookup.is_some() {
                    Zone::load_records(
                        zone,
                        &mut child,
                        spelling,
                        None,
                        child_names.lookup.as_ref(),
                    )?;
                }
            }
            Zone::load(zone, &mut child, None)?;
        } else {
            let (line, keep) = names.prepare(line)?;
            let line = line.as_ref();
            // Validate unmatchable records and retain their TTL and
            // owner state without inserting them under another spelling.
            let mut ignored;
            if !keep || names.lookup.is_some() {
                Zone::load(zone, &mut parser, None)?;
            }
            let target = if keep {
                &mut *zone
            } else {
                ignored = Builders::new();
                &mut ignored
            };
            if let Some((prefix, code)) = super::empty::record(
                line,
                terminated,
                if terminated {
                    record.trailing_comment
                } else {
                    record.commented
                },
                &mut input,
            )? {
                // Isolate the generated record from any pending raw input.
                Zone::load(target, &mut parser, None)?;
                header(&format!(r"{prefix}TYPE{code} \# 0"), &mut parser)?;
                Zone::load_records(target, &mut parser, None, Some(code), names.lookup.as_ref())?;
            } else {
                let (_, spelling) = header(line, &mut parser)?;
                // Flush on a saved spelling so it always belongs to the last
                // record, even with directives and raw TYPE records intermixed.
                if !keep
                    || names.lookup.is_some()
                    || spelling.is_some()
                    || line
                        .split_ascii_whitespace()
                        .next()
                        .is_some_and(|s| s.eq_ignore_ascii_case("$ORIGIN"))
                {
                    // Resolve relative names for extra record scanners as well.
                    Zone::load_records(target, &mut parser, spelling, None, names.lookup.as_ref())?;
                }
            }
        }
        record.data.clear();
        record.commented = false;
    }
    ensure!(
        record.depth == 0 && !record.quoted,
        "unterminated zone record"
    );
    Zone::load(zone, &mut parser, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn charge_expanded_bitmap_and_original_line() {
        let mut zone = zonefile();
        let multiline = "test. TXT \"a\nb\"";
        assert_eq!(
            header(multiline, &mut zone).unwrap().0,
            multiline.len() + 1 + 3
        );
        let line = "s. CSYNC 1 0 TYPE255 TYPE511 TYPE767 TYPE1023";
        // Four 32-byte blocks, two header bytes each and six fixed bytes.
        assert!(header(line, &mut zone).unwrap().0 >= 2 * (4 * 34 + 6));
        let original = "other. 0000000000000001m IN A 192.0.2.1";
        assert_eq!(header(original, &mut zone).unwrap().0, original.len() + 1);
    }
}

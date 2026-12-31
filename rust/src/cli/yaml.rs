//! Resolve exceptional Go YAML spellings before Serde discards scalar style.
//! Use the same parser as serde-saphyr to locate complete plain or explicitly
//! tagged scalars. Only generate numeric literals and escaped strings.
use anyhow::{Context, Result, ensure};
mod bom;
mod boundary;
mod breaks;
mod indent;
mod output;
mod text;
mod time;
mod value;
pub(super) use output::write;
use serde_saphyr::granit_parser::{Event, Options, Parser, ScalarStyle, Span, StrInput};
use serde_yaml_ng::Value;
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
};
pub(super) use time::display;

// go-yaml selects UTF-16 only from a leading BOM. Unlike dotenv, YAML
// rejects malformed pairs and odd trailing bytes instead of replacing them.
pub(super) fn decode(data: Vec<u8>) -> Result<String> {
    let decode = match data.get(..2) {
        Some([0xff, 0xfe]) => u16::from_le_bytes,
        Some([0xfe, 0xff]) => u16::from_be_bytes,
        _ => {
            let text =
                String::from_utf8(data).map_err(|_| anyhow::anyhow!("invalid YAML UTF-8"))?;
            return match text.strip_prefix("\u{feff}\u{feff}") {
                Some(body) => bom::duplicate(body, false),
                None => Ok(text),
            };
        }
    };
    let (pairs, rest) = data[2..].as_chunks::<2>();
    ensure!(rest.is_empty(), "truncated YAML UTF-16");
    let units = pairs.iter().copied().map(decode);
    let text = char::decode_utf16(units)
        .collect::<Result<String, _>>()
        .map_err(|_| anyhow::anyhow!("invalid YAML UTF-16"))?;
    match text.strip_prefix('\u{feff}') {
        Some(body) => bom::duplicate(body, true),
        None => Ok(text),
    }
}

// After the encoding prefix, Go treats a BOM at the start of a
// scalar as data. Use the same rule for span discovery and deserialization.
fn options() -> Options {
    let mut options = Options::default();
    options.bom_inside_document_as_content = true;
    options
}

fn parser(data: &str) -> Parser<'_, StrInput<'_>> {
    Parser::new_from_str_with_options(data, options())
}

enum Number {
    Integer(i128),
    Float(f64),
    Text,
}

fn number(raw: &str) -> Option<Number> {
    use crate::scalar;
    let clean: Cow<'_, str> = match raw.as_bytes().first()? {
        // A leading dot goes directly through strconv.ParseFloat, which
        // only accepts separators between digits. Other numbers in Go
        // yaml/v3 have all underscores stripped before type resolution.
        b'.' => scalar::float_literal(raw)?.1,
        b'0'..=b'9' | b'+' | b'-' if raw.contains('_') => raw.replace('_', "").into(),
        b'0'..=b'9' | b'+' | b'-' => raw.into(),
        _ => return None,
    };
    let integer = scalar::integer(&clean).or_else(|| {
        // yaml/v3 retries binary and octal with the prefix stripped.
        let (digits, radix) = clean
            .strip_prefix("0b")
            .map(|s| (s, 2))
            .or_else(|| clean.strip_prefix("0o").map(|s| (s, 8)))?;
        i64::from_str_radix(digits, radix).ok().map(i128::from)
    });
    if let Some(n) = integer
        && (i64::try_from(n).is_ok() || (!clean.starts_with('+') && u64::try_from(n).is_ok()))
    {
        return Some(Number::Integer(n));
    }
    // Failed octal (08, 09) and overflowing decimals fall back to float.
    // Never treat Rust's inf or NaN spellings as decimal floats.
    if clean
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-'))
    {
        let n: f64 = clean.parse().ok()?;
        return Some(if n.is_finite() {
            Number::Float(n)
        } else {
            Number::Text
        });
    }
    let digits = clean.strip_prefix(['-', '+']).unwrap_or(&clean);
    let radix = match digits.as_bytes() {
        [b'0', b'x' | b'X', ..] => 16,
        [b'0', b'o' | b'O', ..] => 8,
        [b'0', b'b' | b'B', ..] => 2,
        _ => return None,
    };
    (digits.len() > 2 && digits[2..].chars().all(|c| c.is_digit(radix))).then_some(Number::Text)
}

fn literal(raw: &str, int: bool, float: bool) -> Result<Option<String>> {
    if !int && !float && matches!(raw, "true" | "True" | "TRUE" | "false" | "False" | "FALSE") {
        return Ok(Some(raw.to_lowercase()));
    }
    let n = number(raw);
    if int {
        ensure!(
            matches!(n, Some(Number::Integer(_))),
            "invalid YAML integer"
        );
    }
    Ok(match n {
        Some(Number::Integer(n)) if float => {
            // Go accepts a signed integer as !!float but rejects uint64.
            ensure!(i64::try_from(n).is_ok(), "invalid YAML float");
            Some(ryu::Buffer::new().format_finite(n as f64).to_owned())
        }
        Some(Number::Integer(n)) => Some(n.to_string()),
        Some(Number::Float(n)) => Some(ryu::Buffer::new().format_finite(n).to_owned()),
        Some(Number::Text) if !float => Some(serde_json::to_string(raw)?),
        // A non-finite root key keeps its spelling in map[string]any.
        // As a value or a nested key it still resolves as a float.
        _ if matches!(raw, ".nan" | ".NaN" | ".NAN")
            || matches!(
                raw.strip_prefix(['+', '-']).unwrap_or(raw),
                ".inf" | ".Inf" | ".INF"
            ) =>
        {
            Some(raw.to_owned())
        }
        _ if float => anyhow::bail!("invalid YAML float"),
        _ => None,
    })
}

struct Edits<'a> {
    data: &'a str,
    output: String,
    last: usize,
    bytes: usize,
    markers: Vec<usize>,
}

impl<'a> Edits<'a> {
    fn new(data: &'a str, budget: &serde_saphyr::Budget) -> Self {
        Self {
            data,
            output: String::new(),
            last: 0,
            bytes: budget.max_total_scalar_bytes,
            markers: Vec::new(),
        }
    }

    // Spanned keys refer to their definition in the normalized input,
    // including those replayed through a mapping alias.
    fn position(&self, span: Span) -> Result<usize> {
        let start = span
            .start
            .byte_offset()
            .context("missing YAML key offset")?;
        Ok(self.output.len()
            + start
                .checked_sub(self.last)
                .context("overlapping YAML key")?)
    }

    fn defer_error(&mut self, span: Span, keys: &mut value::KeyInfo) -> Result<()> {
        let tag = "!<tag:yaml.org,2002:str>";
        self.charge(tag.len())?;
        self.replace(span.tag_span().context("missing YAML scalar tag")?, tag)?;
        keys.invalid.insert(self.position(span)?);
        Ok(())
    }

    fn charge(&mut self, count: usize) -> Result<()> {
        ensure!(count <= self.bytes, "YAML scalar budget exceeded");
        self.bytes -= count;
        Ok(())
    }

    fn binary(
        &mut self,
        span: Span,
        value: &str,
        target: &str,
        key: bool,
        keys: &mut value::KeyInfo,
    ) -> Result<Option<Vec<u8>>> {
        use base64::{
            Engine, alphabet,
            engine::general_purpose::{GeneralPurpose, PAD, STANDARD},
        };
        // encoding/base64 accepts nonzero discarded pad bits and ignores
        // only CR/LF. Spaces and tabs inside the input remain errors.
        const GO: GeneralPurpose = GeneralPurpose::new(
            &alphabet::STANDARD,
            PAD.with_decode_allow_trailing_bits(true),
        );
        let Ok(raw) = GO.decode(value.replace(['\r', '\n'], "")) else {
            self.defer_error(span, keys)?;
            return Ok(None);
        };
        if raw.is_empty() {
            return Ok(None);
        }
        let invalid = std::str::from_utf8(&raw).is_err();
        let new = if !invalid {
            STANDARD.encode(&raw)
        } else if target == "json" || (key && !target.is_empty()) {
            STANDARD.encode(super::dotenv::replace_invalid(&raw))
        } else {
            // A discarded default never enters a Rust setting. Keep the
            // validation attached to its definition in case an alias uses it.
            if key || !matches!(target, "env" | "dotenv" | "yaml" | "yml" | "toml") {
                self.defer_error(span, keys)?;
                return Ok(None);
            }
            // Keep the octets in a tagged value for byte-preserving output.
            // Only generated markers change in the comparison document.
            let tag = "!<tag:yaml.org,2002:str>";
            self.charge(tag.len() + 1)?;
            self.replace(span.tag_span().context("missing YAML binary tag")?, tag)?;
            let marked = format!("B{}", STANDARD.encode(&raw));
            self.replace(span, &marked)?;
            self.markers.push(self.output.len() - marked.len());
            return Ok(Some(raw));
        };
        if new != value {
            self.charge(new.len().saturating_sub(value.len()))?;
            self.replace(span, &new)?;
        }
        Ok(invalid.then_some(raw))
    }

    fn date(
        &mut self,
        span: Span,
        role: Role,
        raw: &str,
        canonical: &str,
        block: bool,
    ) -> Result<()> {
        let text = match role {
            Role::RootKey => raw.to_owned(),
            Role::Key => time::display(canonical, true),
            Role::Value => canonical.to_owned(),
        };
        let new = if block {
            text
        } else {
            serde_json::to_string(&text)?
        };
        self.charge(new.len())?;
        self.replace(span, &new)?;
        if role == Role::Value {
            self.markers
                .push(self.output.len() - new.len() + usize::from(!block));
        }
        Ok(())
    }

    fn replace(&mut self, span: Span, new: &str) -> Result<()> {
        let Some(range) = span.byte_range() else {
            anyhow::bail!("missing YAML source range");
        };
        ensure!(
            range.start >= self.last && span.slice(self.data).is_some(),
            "invalid YAML source range"
        );
        self.output.push_str(&self.data[self.last..range.start]);
        self.output.push_str(new);
        if new.is_empty() {
            // When removing a tag on the first key, also remove its
            // horizontal separator. Otherwise it indents the entire map.
            let tail = self.data[range.end..].trim_start_matches([' ', '\t']);
            self.last = self.data.len() - tail.len();
            return Ok(());
        }
        // For literal and folded blocks the parser spans the body, its
        // final line break and even the indentation of the next field.
        // Leave all trailing layout in the source stream.
        self.last = range.start
            + self.data[range]
                .trim_end_matches([' ', '\t', '\r', '\n'])
                .len();
        Ok(())
    }
}

// Resolve merges after parsing, using positions of actual merge keys
// recorded before scalar normalization. Quoted << remains ordinary text.
// Do not include a configuration excerpt in parser diagnostics.
fn read_yaml(data: &str, keys: &value::KeyInfo) -> Result<Value> {
    let options = serde_saphyr::options! {
        // Long sequences can legitimately reuse the same scalar hundreds
        // of times. Keep the absolute alias, replay, byte and depth limits.
        budget: serde_saphyr::budget! { enforce_alias_anchor_ratio: false },
        // Key spelling was already checked on the original events. Go
        // assigns later entries when distinct spellings resolve identically.
        duplicate_keys: serde_saphyr::DuplicateKeyPolicy::PassThrough,
        merge_keys: serde_saphyr::MergeKeyPolicy::AsOrdinary,
        bom_inside_document_as_content: true,
        strict_booleans: true,
        legacy_octal_numbers: true,
        with_snippet: false,
        non_finite_float_policy: serde_saphyr::NonFiniteFloatPolicy::PassThrough,
    };
    serde_saphyr::from_str_with_options::<value::Resolved>(data, options)?.resolve(keys)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    RootKey,
    Key,
    Value,
}

// Go checks node kind and decoded key text before resolving types and
// expanding merges. For example 08 and '08' conflict, but 01 and 1 do not.
#[derive(Hash, PartialEq, Eq)]
enum Key<'a> {
    Scalar(Cow<'a, str>),
    Alias(&'a str),
}
#[derive(Default)]
struct Keys<'a> {
    pos: usize,
    key: bool,
    seen: HashSet<Key<'a>>,
}

// go-yaml ends an alias at a mapping colon. Granit allows colons in
// names, and in block mappings can fail before emitting the alias. Probe
// a spaced copy first, keeping only insertions at actual alias tokens.
// A quoted string, comment or block containing "*name:" stays unchanged.
fn alias_keys<'a>(data: &'a str, budget: &serde_saphyr::Budget) -> Result<Cow<'a, str>> {
    use regex::Regex;
    use std::sync::LazyLock;
    static KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(\*[a-zA-Z0-9_-]+):").unwrap());
    if !data.contains('*') {
        return Ok(data.into());
    }
    let Cow::Owned(probe) = KEY.replace_all(data, "$1 :") else {
        return Ok(data.into());
    };
    // A quoted continuation before an alias must not stop the probe.
    let probe = breaks::block_comments(breaks::mask_continuations(&probe), budget);
    let mut candidates = KEY.find_iter(data).enumerate().peekable();
    let mut out = String::new();
    let mut last = 0;
    let mut depth = 0;
    let mut aliases = 0;
    for item in parser(&probe).take(budget.max_events) {
        let Ok((event, span)) = item else { break };
        match event {
            Event::DocumentEnd { .. } => break,
            Event::MappingStart { .. } | Event::SequenceStart { .. } => {
                depth += 1;
                ensure!(depth <= budget.max_depth, "YAML nesting too deep");
            }
            Event::MappingEnd { .. } | Event::SequenceEnd { .. } => depth -= 1,
            Event::Alias { .. } => {
                aliases += 1;
                ensure!(aliases <= budget.max_aliases, "too many YAML aliases");
                let end = span
                    .end
                    .byte_offset()
                    .context("missing YAML alias offset")?;
                while let Some((n, m)) = candidates.next_if(|(n, m)| m.end() - 1 + n <= end) {
                    let colon = m.end() - 1;
                    if colon + n == end {
                        out.push_str(&data[last..colon]);
                        out.push(' ');
                        last = colon;
                    }
                }
            }
            _ => {}
        }
    }
    if last == 0 {
        return Ok(data.into());
    }
    out.push_str(&data[last..]);
    Ok(out.into())
}

// Granit skips column-zero BOMs throughout the document prefix. Go
// only strips the encoding marker at byte zero. End the implicit prefix
// before a BOM that follows a blank or comment line, so it starts a scalar.
fn document(data: &str) -> Cow<'_, str> {
    let body = data.strip_prefix('\u{feff}').unwrap_or(data);
    if body.contains('\u{feff}') {
        let mut rest = body;
        while let Some((i, sep)) = rest
            .match_indices(['\n', '\r', '\u{85}', '\u{2028}', '\u{2029}'])
            .next()
        {
            let line = rest[..i].trim_start_matches([' ', '\t']);
            if !line.is_empty() && !line.starts_with('#') {
                break;
            }
            rest = &rest[i + sep.len()..];
            if rest.starts_with('\u{feff}') {
                let mut explicit = data.to_owned();
                explicit.insert_str(data.len() - rest.len(), "---\n");
                return explicit.into();
            }
        }
    }
    data.into()
}

pub(super) fn parse(data: &str, target: &str) -> Result<Value> {
    let budget = serde_saphyr::Budget::default();
    let source = document(data);
    let normalized = alias_keys(&source, &budget)?;
    let quoted = breaks::normalize(&normalized, &budget)?;
    let layout = breaks::layout(&quoted, &budget)?;
    let indented = indent::normalize(&layout, &budget)?;
    let data = indented.as_ref();
    let mut edits = Edits::new(data, &budget);
    let mut keys = value::KeyInfo::default();
    let mut end = data.len();
    let mut aliases = 0;
    let mut merge_anchors = HashSet::new();
    let mut merge_key = None;
    let mut anchors: HashMap<usize, (bool, String, String)> = HashMap::new();
    let mut stack: Vec<Option<Keys<'_>>> = Vec::new();
    let mut binary_anchors = HashMap::<usize, (bool, String)>::new();
    let mut date_anchors: HashMap<usize, (Role, String, String)> = HashMap::new();
    // Bound the entire source by the scalar budget. The
    // event index also bounds nodes for documents without aliases.
    let mut text = (target.is_empty()
        && data.len() >= 16 * 1024
        && data.len() <= budget.max_total_scalar_bytes
        && budget
            .max_reader_input_bytes
            .is_none_or(|n| data.len() <= n))
    .then(text::Text::default);
    for (idx, item) in parser(data).enumerate() {
        ensure!(idx < budget.max_events, "too many YAML events");
        let (event, span) = item.map_err(|_| anyhow::anyhow!("invalid YAML"))?;
        // Apply the same collection limit before recursive deserialization.
        // A deep flow-style document can otherwise exhaust a small stack
        // before serde-saphyr has seen the offending event.
        if matches!(
            event,
            Event::MappingStart { .. } | Event::SequenceStart { .. }
        ) {
            ensure!(stack.len() < budget.max_depth, "YAML nesting too deep");
        }
        // go-yaml decodes collections by their node kind regardless of
        // scalar tags. Remove just the tag before the typed pass, leaving
        // anchors, children and their own tags for normal validation.
        if matches!(
            event,
            Event::MappingStart { tag: Some(_), .. } | Event::SequenceStart { tag: Some(_), .. }
        ) {
            edits.replace(span.tag_span().context("missing YAML collection tag")?, "")?;
        }
        if let Some(tree) = &mut text
            && (idx >= budget.max_nodes
                || stack.len() + 1 >= budget.max_depth
                || !tree.push(&event))
        {
            text = None;
        }
        if let Some(pos) = merge_key.take()
            && matches!(event, Event::Alias { .. })
        {
            keys.merge_aliases.insert(pos);
        }
        let key = if let Some(Some(current)) = stack.last_mut()
            && event.is_node()
        {
            current.key = !current.key;
            if current.key {
                let name = match &event {
                    Event::Scalar { value, .. } => Key::Scalar(value.clone()),
                    Event::Alias { .. } => {
                        Key::Alias(span.slice(data).context("invalid YAML key alias")?)
                    }
                    _ => anyhow::bail!("expected a scalar YAML key"),
                };
                if !current.seen.insert(name) {
                    keys.duplicates.insert(current.pos);
                }
            }
            current.key
        } else {
            false
        };
        let root_key = stack.len() == 1 && key;
        let role = if root_key {
            Role::RootKey
        } else if key {
            Role::Key
        } else {
            Role::Value
        };
        match event {
            Event::DocumentStart {
                version: Some(v), ..
            } => {
                ensure!(v.major == 1 && v.minor == 1, "incompatible YAML version");
            }
            // Go's yaml.Unmarshal consumes a single document. Use its
            // actual parser boundary so --- in a quoted or block scalar
            // remains data and subsequent documents cannot affect settings.
            Event::DocumentEnd { .. } => {
                end = boundary::check(data, span)?;
                break;
            }
            Event::MappingStart { .. } => stack.push(Some(Keys {
                pos: edits.position(span)?,
                ..Keys::default()
            })),
            Event::SequenceStart { .. } => stack.push(None),
            Event::MappingEnd { .. } | Event::SequenceEnd { .. } => {
                stack.pop();
            }
            Event::Alias { anchor_id, .. } => {
                aliases += 1;
                ensure!(aliases <= budget.max_aliases, "too many YAML aliases");
                if key && merge_anchors.contains(&anchor_id) {
                    // An alias referencing a merge key is a literal key.
                    edits.charge(4)?;
                    edits.replace(span, "'<<'")?;
                }
                if let Some((was_key, other)) = binary_anchors.get(&anchor_id)
                    && *was_key != key
                {
                    edits.charge(other.len())?;
                    if key {
                        keys.typed.insert(edits.position(span)?);
                    }
                    edits.replace(span, other)?;
                    if !key {
                        edits.markers.push(edits.output.len() - other.len());
                    }
                    continue;
                }
                if let Some((original, raw, stamp)) = date_anchors.get(&anchor_id)
                    && *original != role
                {
                    if root_key {
                        edits.charge(raw.len())?;
                        keys.root_typed.insert(raw.clone());
                    }
                    if role == Role::Key {
                        let pos = edits.position(span)?;
                        edits.charge(raw.len())?;
                        keys.names.insert(pos, raw.clone());
                        keys.typed.insert(pos);
                    }
                    edits.date(span, role, raw, stamp, false)?;
                }
                if let Some((is_key, other, raw)) = anchors.get(&anchor_id)
                    && *is_key != root_key
                {
                    if root_key {
                        edits.charge(raw.len())?;
                        keys.root_typed.insert(raw.clone());
                    }
                    if role == Role::Key {
                        edits.charge(raw.len())?;
                        keys.names.insert(edits.position(span)?, raw.clone());
                    }
                    edits.charge(other.len())?;
                    edits.replace(span, other)?;
                }
            }
            Event::Scalar {
                value,
                tag,
                style,
                anchor_id,
                ..
            } => {
                edits.charge(value.len())?;
                // An explicit ! leaves Go's implicit resolution enabled.
                // Other non-schema tags on scalars keep their decoded text.
                // Change only the tag so folded blocks, quotes and anchors
                // remain under the parser's control.
                let mut tag = tag;
                if let Some(t) = &tag {
                    let kind = t.suffix_in_namespace("tag:yaml.org,2002:");
                    match kind.as_deref() {
                        _ if t.parts() == ("", "!") => {
                            // A plain key may begin with --- after a tag.
                            // Keep it out of column zero on the next parse.
                            if value.starts_with("---") || value.starts_with("...") {
                                continue;
                            }
                            let token = span.tag_span().context("missing non-specific tag")?;
                            if matches!(style, ScalarStyle::Plain { implicit: true, .. }) {
                                // Deleting the only token in [! ] would lose
                                // the null element, including an anchor on it.
                                let null = "!<tag:yaml.org,2002:null>";
                                edits.charge(null.len())?;
                                edits.replace(token, null)?;
                                continue;
                            }
                            edits.replace(token, "")?;
                            tag = None;
                        }
                        Some("binary") => {
                            if key || anchor_id != 0 {
                                keys.typed.insert(edits.position(span)?);
                            }
                            if let Some(raw) = edits.binary(span, &value, target, key, &mut keys)?
                                && anchor_id != 0
                                && target != "json"
                            {
                                // Invalid bytes become replacement characters in
                                // keys, but survive in values. Save the opposite
                                // spelling for aliases used in the other role.
                                use base64::{Engine, engine::general_purpose::STANDARD};
                                ensure!(
                                    binary_anchors.len() < budget.max_anchors,
                                    "too many YAML anchors"
                                );
                                let other = if key {
                                    format!("B{}", STANDARD.encode(raw))
                                } else {
                                    format!(
                                        "!<tag:yaml.org,2002:binary> {}",
                                        STANDARD.encode(super::dotenv::replace_invalid(&raw))
                                    )
                                };
                                edits.charge(other.len())?;
                                binary_anchors.insert(anchor_id, (key, other));
                            }
                            continue;
                        }
                        Some("bool")
                            if !matches!(
                                value.as_ref(),
                                "true" | "True" | "TRUE" | "false" | "False" | "FALSE"
                            ) =>
                        {
                            edits.defer_error(span, &mut keys)?;
                            continue;
                        }
                        Some("null")
                            if !matches!(value.as_ref(), "null" | "Null" | "NULL" | "~" | "") =>
                        {
                            edits.defer_error(span, &mut keys)?;
                            continue;
                        }
                        Some("int" | "float" | "bool" | "null" | "str" | "timestamp") => {}
                        Some("merge") if key && value == "<<" => {}
                        _ => {
                            let token = "!<tag:yaml.org,2002:str>";
                            edits.charge(token.len())?;
                            edits.replace(span.tag_span().context("missing scalar tag")?, token)?;
                            if (key || anchor_id != 0) && kind.as_deref() != Some("merge") {
                                keys.typed.insert(edits.position(span)?);
                            }
                            continue;
                        }
                    }
                }
                let boolean = tag
                    .as_ref()
                    .is_some_and(|t| t.is_yaml_core_schema_tag("bool"));
                let int = tag
                    .as_ref()
                    .is_some_and(|t| t.is_yaml_core_schema_tag("int"));
                let float = tag
                    .as_ref()
                    .is_some_and(|t| t.is_yaml_core_schema_tag("float"));
                let plain = matches!(
                    style,
                    ScalarStyle::Plain {
                        implicit: false,
                        ..
                    }
                );
                if key || anchor_id != 0 {
                    let pos = edits.position(span)?;
                    if key
                        && value == "<<"
                        && ((plain && tag.is_none())
                            || tag.as_ref().is_some_and(|t| {
                                t.suffix_in_namespace("tag:yaml.org,2002:").as_deref()
                                    == Some("merge")
                            }))
                    {
                        keys.merges.insert(pos);
                        merge_key = Some(pos);
                        if anchor_id != 0 {
                            merge_anchors.insert(anchor_id);
                        }
                    } else if !root_key
                        && (matches!(
                            value.as_ref(),
                            "true" | "True" | "TRUE" | "false" | "False" | "FALSE"
                        ) || matches!(
                            value.as_bytes().first(),
                            Some(b'0'..=b'9' | b'+' | b'-' | b'.')
                        ))
                    {
                        // Preserve potential numbers and booleans. For actual
                        // strings the decoded text already has this spelling.
                        keys.names.insert(pos, value.to_string());
                    }
                }
                let timestamp = tag.as_ref().is_some_and(|t| {
                    t.suffix_in_namespace("tag:yaml.org,2002:").as_deref() == Some("timestamp")
                });
                if timestamp || (plain && tag.is_none()) {
                    if let Some(stamp) = time::canonical(&value) {
                        if timestamp {
                            edits.replace(span.tag_span().context("missing timestamp tag")?, "")?;
                        }
                        if anchor_id != 0 {
                            ensure!(
                                date_anchors.len() < budget.max_anchors,
                                "too many YAML anchors"
                            );
                            date_anchors
                                .insert(anchor_id, (role, value.to_string(), stamp.clone()));
                        }
                        if root_key {
                            keys.root_typed.insert(value.to_string());
                        }
                        if role == Role::Key {
                            let pos = edits.position(span)?;
                            keys.names.insert(pos, value.to_string());
                            keys.typed.insert(pos);
                        }
                        edits.date(
                            span,
                            role,
                            &value,
                            &stamp,
                            matches!(
                                style,
                                ScalarStyle::Literal { .. } | ScalarStyle::Folded { .. }
                            ),
                        )?;
                        continue;
                    }
                    if timestamp {
                        edits.defer_error(span, &mut keys)?;
                        continue;
                    }
                }
                if !int
                    && !boolean
                    && !float
                    && (tag.is_some() || !plain || span.slice(data) != Some(value.as_ref()))
                {
                    continue;
                }
                // Leave the common short decimal spellings to serde-saphyr.
                if !root_key
                    && anchor_id == 0
                    && !int
                    && !float
                    && value.len() < 19
                    && !value.contains(['_', 'e', 'E'])
                    && !value
                        .strip_prefix(['+', '-'])
                        .unwrap_or(&value)
                        .starts_with('0')
                {
                    continue;
                }
                let literal = match literal(&value, int, float) {
                    Ok(Some(text)) => text,
                    Ok(None) => continue,
                    Err(_) if int || float => {
                        edits.defer_error(span, &mut keys)?;
                        continue;
                    }
                    Err(e) => return Err(e),
                };
                // Viper reads the root into map[string]any. Only scalar
                // aliases crossing that boundary need a different spelling.
                // Keep collections and all other aliases in the YAML parser.
                let (new, other) = if root_key {
                    if !literal.starts_with('"') {
                        keys.root_typed.insert(value.to_string());
                    }
                    (serde_json::to_string(&value)?, Some(literal))
                } else {
                    (
                        literal,
                        (anchor_id != 0)
                            .then(|| serde_json::to_string(&value))
                            .transpose()?,
                    )
                };
                if anchor_id != 0
                    && let Some(other) = other
                {
                    ensure!(anchors.len() < budget.max_anchors, "too many YAML anchors");
                    anchors.insert(anchor_id, (root_key, other, value.to_string()));
                }
                if root_key
                    && tag.is_some()
                    && let Some(tag) = span.tag_span()
                {
                    edits.replace(tag, "")?;
                }
                if span.slice(data) != Some(&new) {
                    edits.charge(new.len().saturating_sub(value.len()))?;
                    edits.replace(span, &new)?;
                }
            }
            _ => {}
        }
    }
    // The Go reader validates source characters even when later
    // documents are skipped. Check raw characters, not decoded escapes.
    let tail = data.get(end..).context("invalid YAML document boundary")?;
    ensure!(
        tail.chars()
            .all(|c| matches!(c, '\t' | '\n' | '\r' | '\u{85}')
                || !(c.is_control() || matches!(c, '\u{fffe}' | '\u{ffff}'))),
        "invalid YAML source character"
    );
    let data = &data[..end];
    ensure!(edits.last <= end, "YAML token exceeds document boundary");
    if edits.last == 0
        && keys.duplicates.is_empty()
        && let Some(root) = text.and_then(text::Text::finish)
    {
        return Ok(root);
    }
    let input = if edits.last == 0 {
        data
    } else {
        edits.output.push_str(&data[edits.last..]);
        &edits.output
    };
    let mut value = read_yaml(input, &keys)?;
    if !edits.markers.is_empty() {
        let mut mask = edits.output.into_bytes();
        for offset in edits.markers {
            mask[offset] = match mask[offset] {
                b'0'..=b'9' => b'X',
                b'B' => b'Y',
                _ => anyhow::bail!("invalid scalar marker location"),
            };
        }
        let shadow = read_yaml(std::str::from_utf8(&mask)?, &keys)?;
        time::resolve(&mut value, &shadow, target)?;
    }
    if let Some(map) = value.as_mapping_mut() {
        // A null key cannot be decoded into Go's string-keyed root.
        map.remove(Value::Null);
    }
    Ok(value)
}

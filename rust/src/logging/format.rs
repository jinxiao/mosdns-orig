//! Keep the documented order for human readers and line-oriented collectors.
//! serde_json stores object fields in alphabetical order by default.
use super::{Format, Logger};
use jiff::Timestamp;
use serde::ser::{Serialize, SerializeMap, Serializer};
use serde_json::Value;
use smallvec::SmallVec;
use std::{borrow::Cow, fmt::Write, sync::LazyLock};

struct Fields<'a>(SmallVec<[(&'a str, &'a Value); 12]>);

impl<'a> Fields<'a> {
    fn new(value: &'a Value) -> Self {
        let mut fields = SmallVec::new();
        if let Some(map) = value.as_object() {
            let upstream_error = map.contains_key("upstream_index");
            for (key, value) in map {
                fields.push((key.as_str(), value));
            }
            fields.sort_by_key(|&(key, _)| match key {
                "uqid" => 0,
                "client" => 1,
                "qname" => 2,
                "qclass" if upstream_error => 3,
                "qtype" => 4,
                "qclass" => 5,
                "sequence" | "cache" | "forward" | "fallback" | "upstream_index" => 6,
                "rule" | "index" | "branch" | "upstream_tag" => 7,
                "exec" | "tag" => 8,
                "result" => 9,
                "matcher" => 10,
                "rcode" => 11,
                "elapsed" => 12,
                "error" => 14,
                _ => 13,
            });
        }
        Self(fields)
    }
}

impl Serialize for Fields<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for &(key, value) in &self.0 {
            map.serialize_entry(key, value)?;
        }
        map.end()
    }
}

#[derive(serde::Serialize)]
struct Entry<'a> {
    level: &'a str,
    ts: f64,
    #[serde(skip_serializing_if = "str::is_empty")]
    logger: &'a str,
    msg: &'a str,
    #[serde(flatten)]
    fields: Fields<'a>,
}

impl Logger {
    // NULL RDATA can place control codes or invalid UTF-8 in a DNS dump. Keep
    // these bytes separate from Value::String until the final encoding.
    pub(super) fn emit_binary_packet(
        &self,
        tag: &str,
        msg: &str,
        fields: &Value,
        key: &str,
        bytes: &[u8],
    ) {
        let mut line = self.render("info", tag, msg, fields);
        match self.format {
            Format::Pretty => {
                write!(line, " {}=", text(key, false)).unwrap();
                quote(&mut line, bytes);
            }
            Format::Console | Format::Json => {
                // The query summary is nonempty, with the packet last.
                // Use the standard JSON encoder on each valid run. Go
                // emits one escape per invalid byte, even when a partial
                // multibyte character extends to the end of the record.
                let space = if matches!(self.format, Format::Console) {
                    " "
                } else {
                    ""
                };
                if !line.ends_with('}') {
                    return;
                }
                line.pop();
                write!(
                    line,
                    ",{space}{}:{space}\"",
                    serde_json::to_string(key).unwrap()
                )
                .unwrap();
                for chunk in bytes.utf8_chunks() {
                    // Zap uses a numeric escape for backspace and form
                    // feed, even though JSON also permits \b and \f.
                    for part in chunk.valid().split_inclusive(['\x08', '\x0c']) {
                        let text = part.trim_end_matches(['\x08', '\x0c']);
                        if !text.is_empty() {
                            let quoted = serde_json::to_string(text).unwrap();
                            line.push_str(&quoted[1..quoted.len() - 1]);
                        }
                        if let Some(b) = part.as_bytes().get(text.len()) {
                            write!(line, "\\u{b:04x}").unwrap();
                        }
                    }
                    for _ in chunk.invalid() {
                        line.push_str(r"\ufffd");
                    }
                }
                line.push_str("\"}");
            }
        }
        self.write_line(line);
    }

    pub(super) fn render(&self, level: &str, tag: &str, msg: &str, fields: &Value) -> String {
        let now = Timestamp::now();
        let fields = Fields::new(fields);
        match self.format {
            Format::Json => serde_json::to_string(&Entry {
                level,
                ts: now.as_nanosecond() as f64 / 1e9,
                logger: tag,
                msg,
                fields,
            })
            .expect("log fields are JSON values"),
            Format::Console => {
                let mut line = now
                    .to_zoned_datetime(self.zone.clone())
                    .strftime("%Y-%m-%dT%H:%M:%S%.3f%z")
                    .to_string();
                if line.ends_with("+0000") {
                    line.truncate(line.len() - 5);
                    line.push('Z');
                }
                write!(line, "\t{}", level.to_ascii_uppercase()).unwrap();
                for item in [tag, msg] {
                    if !item.is_empty() {
                        write!(line, "\t{}", text(item, true)).unwrap();
                    }
                }
                if !fields.0.is_empty() {
                    line.push_str("\t{");
                    for (i, (key, value)) in fields.0.into_iter().enumerate() {
                        if i != 0 {
                            line.push_str(", ");
                        }
                        write!(line, "{}: {value}", serde_json::to_string(key).unwrap()).unwrap();
                    }
                    line.push('}');
                }
                line
            }
            Format::Pretty => {
                let mut line = format!(
                    "{} [{}]",
                    self.zone.to_datetime(now).strftime("%Y-%m-%d %H:%M:%S%.3f"),
                    level.to_ascii_uppercase()
                );
                if !tag.is_empty() {
                    write!(line, " [{}]", text(tag, false)).unwrap();
                }
                if !msg.is_empty() {
                    write!(line, " {}", text(msg, true)).unwrap();
                }
                for (key, value) in fields.0 {
                    let label = match key {
                        "qname" => "domain",
                        "qtype" => "type",
                        "qclass" => "class",
                        "rcode" => "status",
                        "upstream_tag" => "upstream",
                        _ => key,
                    };
                    write!(line, " {}={}", text(label, false), pretty(key, value)).unwrap();
                }
                line
            }
        }
    }
}

// Go's strconv.IsPrint allows letters, marks, numbers, punctuation, symbols
// and ASCII space. In particular, Unicode line separators must be escaped.
fn printable(c: char) -> bool {
    if c.is_ascii() {
        return !c.is_ascii_control();
    }
    // Common duration suffix in query summaries.
    if c == 'µ' {
        return true;
    }
    static PRINT: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"[\pL\pM\pN\pP\pS]").unwrap());
    PRINT.is_match(c.encode_utf8(&mut [0; 4]))
}

fn text(value: &str, message: bool) -> Cow<'_, str> {
    if !value.is_empty()
        && value
            .chars()
            .all(|c| printable(c) && (message || !matches!(c, ' ' | '=' | '"' | '\\')))
    {
        return Cow::Borrowed(value);
    }
    let mut escaped = String::with_capacity(value.len() + 2);
    quote(&mut escaped, value.as_bytes());
    Cow::Owned(escaped)
}

fn quote(escaped: &mut String, value: &[u8]) {
    escaped.push('"');
    for chunk in value.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '"' | '\\' => {
                    escaped.push('\\');
                    escaped.push(c);
                }
                '\x07' => escaped.push_str(r"\a"),
                '\x08' => escaped.push_str(r"\b"),
                '\t' => escaped.push_str(r"\t"),
                '\n' => escaped.push_str(r"\n"),
                '\x0b' => escaped.push_str(r"\v"),
                '\x0c' => escaped.push_str(r"\f"),
                '\r' => escaped.push_str(r"\r"),
                _ if printable(c) => escaped.push(c),
                _ if c.is_ascii() => write!(escaped, "\\x{:02x}", c as u32).unwrap(),
                _ if c as u32 <= 0xffff => write!(escaped, "\\u{:04x}", c as u32).unwrap(),
                _ => write!(escaped, "\\U{:08x}", c as u32).unwrap(),
            }
        }
        for b in chunk.invalid() {
            write!(escaped, "\\x{b:02x}").unwrap();
        }
    }
    escaped.push('"');
}

pub(super) fn pretty<'a>(key: &str, value: &'a Value) -> Cow<'a, str> {
    if let Some(s) = value.as_str() {
        return text(s, false);
    }
    if let Some(n) = value.as_u64().and_then(|v| u16::try_from(v).ok()) {
        let mnemonic = match key {
            "qtype" => crate::wire::type_mnemonic(n),
            "qclass" => domain::base::iana::Class::from_int(n).to_mnemonic_str(),
            "rcode" => return crate::records::rcode_text(n),
            _ => None,
        };
        if let Some(name) = mnemonic {
            return name.into();
        }
    }
    Cow::Owned(value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logging::Config;
    use serde_json::json;

    #[test]
    fn go_quoting_keeps_records_on_one_line() {
        let mut packet = String::new();
        quote(&mut packet, b"a\n\xff\r\xf0\x9f");
        assert_eq!(packet, r#""a\n\xff\r\xf0\x9f""#);
        assert_eq!(pretty("rcode", &json!(16)), "BADSIG");
        assert_eq!(pretty("rcode", &json!(4094)), "4094");
        assert_eq!(text("测试 🐈", true), "测试 🐈");
        assert_eq!(text("a=b", false), r#""a=b""#);
        assert_eq!(text("\x1b[31m\x07\n", false), r#""\x1b[31m\a\n""#);
        assert_eq!(
            text("a\u{2028}b\u{85}c\u{200b}\u{e000}", false),
            r#""a\u2028b\u0085c\u200b\ue000""#
        );
        let logger = Config::default().prepare().unwrap();
        let line = logger.render("info", "name\n", "line\nbreak", &json!({"field\r":"a=b"}));
        assert!(line.ends_with(r#"["name\n"] "line\nbreak" "field\r"="a=b""#));
    }

    #[test]
    fn console_omits_empty_columns_and_quotes_delimiters() {
        let logger = Config {
            format: "console".into(),
            ..Default::default()
        }
        .prepare()
        .unwrap();
        let line = logger.render("warn", "", "no fields", &json!({}));
        assert!(line.ends_with("\tWARN\tno fields"));
        let line = logger.render("warn", "tag\t2", "error", &json!({"error":"failed\n"}));
        assert!(line.ends_with("\tWARN\t\"tag\\t2\"\terror\t{\"error\": \"failed\\n\"}"));
    }
}

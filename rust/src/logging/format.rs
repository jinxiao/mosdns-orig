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

// Zap uses shortest fixed-point decimals for timestamps and durations.
// Keep the ordinary compact JSON encoder for strings and containers, except
// for two control escapes and the spaces in console context objects.
struct Zap {
    console: bool,
}

impl serde_json::ser::Formatter for Zap {
    fn write_f64<W: ?Sized + std::io::Write>(
        &mut self,
        out: &mut W,
        value: f64,
    ) -> std::io::Result<()> {
        let mut buffer = ryu::Buffer::new();
        let s = buffer.format_finite(value);
        if s.contains('e') {
            return out.write_all(crate::scalar::decimal(value, true).as_bytes());
        }
        out.write_all(s.strip_suffix(".0").unwrap_or(s).as_bytes())
    }

    fn write_char_escape<W: ?Sized + std::io::Write>(
        &mut self,
        out: &mut W,
        c: serde_json::ser::CharEscape,
    ) -> std::io::Result<()> {
        use serde_json::ser::{CharEscape::*, CompactFormatter};
        CompactFormatter.write_char_escape(
            out,
            match c {
                Backspace => AsciiControl(8),
                FormFeed => AsciiControl(12),
                other => other,
            },
        )
    }

    fn begin_object_key<W: ?Sized + std::io::Write>(
        &mut self,
        out: &mut W,
        first: bool,
    ) -> std::io::Result<()> {
        if !first {
            out.write_all(if self.console { b", " } else { b"," })?;
        }
        Ok(())
    }

    fn begin_object_value<W: ?Sized + std::io::Write>(
        &mut self,
        out: &mut W,
    ) -> std::io::Result<()> {
        out.write_all(if self.console { b": " } else { b":" })
    }
}

fn encoded<T: Serialize + ?Sized>(value: &T, console: bool) -> String {
    let mut serializer =
        serde_json::Serializer::with_formatter(Vec::with_capacity(128), Zap { console });
    value
        .serialize(&mut serializer)
        .expect("log fields are JSON values");
    String::from_utf8(serializer.into_inner()).expect("JSON is UTF-8")
}

pub(super) struct Summary<'a> {
    pub id: u32,
    pub client: Option<std::net::IpAddr>,
    pub qname: &'a str,
    pub qtype: u16,
    pub qclass: u16,
    pub rcode: Option<u16>,
    pub elapsed: std::time::Duration,
    pub error: Option<&'a str>,
}

pub(super) fn write_elapsed_text(out: &mut String, duration: std::time::Duration) {
    if duration.is_zero() {
        out.push_str("0s");
    } else if duration.as_secs() < 60 {
        write!(out, "{duration:?}").unwrap();
    } else {
        let seconds = duration.as_secs();
        let minutes = seconds / 60;
        if minutes >= 60 {
            write!(out, "{}h{}m", minutes / 60, minutes % 60).unwrap();
        } else {
            write!(out, "{minutes}m").unwrap();
        }
        write!(out, "{}", seconds % 60).unwrap();
        if duration.subsec_nanos() != 0 {
            let start = out.len();
            write!(out, ".{:09}", duration.subsec_nanos()).unwrap();
            let trimmed = out[start..].trim_end_matches('0').len();
            out.truncate(start + trimmed);
        }
        out.push('s');
    }
}

fn write_zap_f64(out: &mut String, value: f64) {
    let mut buffer = ryu::Buffer::new();
    let s = buffer.format_finite(value);
    if s.contains('e') {
        out.push_str(&crate::scalar::decimal(value, true));
    } else {
        out.push_str(s.strip_suffix(".0").unwrap_or(s));
    }
}

fn write_zap_str(out: &mut String, value: &str) {
    out.push('"');
    let bytes = value.as_bytes();
    let mut start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        let escape = match b {
            b'"' => r#"\""#,
            b'\\' => r"\\",
            b'\n' => r"\n",
            b'\r' => r"\r",
            b'\t' => r"\t",
            0x00..=0x1f => {
                if start < i {
                    out.push_str(&value[start..i]);
                }
                write!(out, "\\u{b:04x}").unwrap();
                start = i + 1;
                continue;
            }
            _ => continue,
        };
        if start < i {
            out.push_str(&value[start..i]);
        }
        out.push_str(escape);
        start = i + 1;
    }
    if start < bytes.len() {
        out.push_str(&value[start..]);
    }
    out.push('"');
}

fn class_mnemonic(n: u16) -> Option<&'static str> {
    match n {
        2 => Some("CS"),
        255 => Some("ANY"),
        _ => domain::base::iana::Class::from_int(n).to_mnemonic_str(),
    }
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
                    if !chunk.valid().is_empty() {
                        let quoted = encoded(chunk.valid(), false);
                        line.push_str(&quoted[1..quoted.len() - 1]);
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

    pub(super) fn emit_summary(&self, tag: &str, msg: &str, summary: &Summary<'_>) {
        self.write_line(self.render_summary_at(Timestamp::now(), tag, msg, summary));
    }

    pub(super) fn render_summary_at(
        &self,
        now: Timestamp,
        tag: &str,
        msg: &str,
        summary: &Summary<'_>,
    ) -> String {
        let mut line = String::with_capacity(256);
        match self.format {
            Format::Json => {
                line.push_str(r#"{"level":"info","ts":"#);
                write_zap_f64(&mut line, now.as_nanosecond() as f64 / 1e9);
                if !tag.is_empty() {
                    line.push_str(r#","logger":"#);
                    write_zap_str(&mut line, tag);
                }
                line.push_str(r#","msg":"#);
                write_zap_str(&mut line, msg);
                write!(line, r#","uqid":{}"#, summary.id).unwrap();
                if let Some(client) = summary.client {
                    write!(line, r#","client":"{client}""#).unwrap();
                }
                line.push_str(r#","qname":"#);
                write_zap_str(&mut line, summary.qname);
                write!(
                    line,
                    r#","qtype":{},"qclass":{}"#,
                    summary.qtype, summary.qclass
                )
                .unwrap();
                if let Some(rcode) = summary.rcode {
                    write!(line, r#","rcode":{rcode}"#).unwrap();
                }
                line.push_str(r#","elapsed":"#);
                write_zap_f64(&mut line, summary.elapsed.as_nanos() as f64 / 1e9);
                if let Some(err) = summary.error {
                    line.push_str(r#","error":"#);
                    write_zap_str(&mut line, err);
                }
                line.push('}');
            }
            Format::Console => {
                let offset = self.zone.to_offset(now);
                let dt = offset.to_datetime(now);
                write!(
                    line,
                    "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}",
                    dt.year(),
                    dt.month(),
                    dt.day(),
                    dt.hour(),
                    dt.minute(),
                    dt.second(),
                    dt.millisecond(),
                )
                .unwrap();
                let secs = offset.seconds();
                if secs == 0 {
                    line.push('Z');
                } else {
                    let sign = if secs < 0 { '-' } else { '+' };
                    let abs = secs.unsigned_abs();
                    write!(line, "{sign}{:02}{:02}", abs / 3600, (abs % 3600) / 60).unwrap();
                }
                line.push_str("\tINFO");
                if !tag.is_empty() {
                    line.push('\t');
                    write_pretty_text(&mut line, tag, true);
                }
                if !msg.is_empty() {
                    line.push('\t');
                    write_pretty_text(&mut line, msg, true);
                }
                write!(line, "\t{{\"uqid\": {}", summary.id).unwrap();
                if let Some(client) = summary.client {
                    write!(line, ", \"client\": \"{client}\"").unwrap();
                }
                line.push_str(", \"qname\": ");
                write_zap_str(&mut line, summary.qname);
                write!(
                    line,
                    ", \"qtype\": {}, \"qclass\": {}",
                    summary.qtype, summary.qclass
                )
                .unwrap();
                if let Some(rcode) = summary.rcode {
                    write!(line, ", \"rcode\": {rcode}").unwrap();
                }
                line.push_str(", \"elapsed\": \"");
                write_elapsed_text(&mut line, summary.elapsed);
                line.push('"');
                if let Some(err) = summary.error {
                    line.push_str(", \"error\": ");
                    write_zap_str(&mut line, err);
                }
                line.push('}');
            }
            Format::Pretty => {
                let dt = self.zone.to_datetime(now);
                write!(
                    line,
                    "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03} [INFO]",
                    dt.year(),
                    dt.month(),
                    dt.day(),
                    dt.hour(),
                    dt.minute(),
                    dt.second(),
                    dt.millisecond(),
                )
                .unwrap();
                if !tag.is_empty() {
                    line.push_str(" [");
                    write_pretty_text(&mut line, tag, false);
                    line.push(']');
                }
                if !msg.is_empty() {
                    line.push(' ');
                    write_pretty_text(&mut line, msg, true);
                }
                write!(line, " uqid={}", summary.id).unwrap();
                if let Some(client) = summary.client {
                    write!(line, " client={client}").unwrap();
                }
                line.push_str(" domain=");
                write_pretty_text(&mut line, summary.qname, false);
                line.push_str(" type=");
                match crate::wire::type_mnemonic(summary.qtype) {
                    Some(name) => line.push_str(name),
                    None => write!(line, "{}", summary.qtype).unwrap(),
                }
                line.push_str(" class=");
                match class_mnemonic(summary.qclass) {
                    Some(name) => line.push_str(name),
                    None => write!(line, "{}", summary.qclass).unwrap(),
                }
                if let Some(rcode) = summary.rcode {
                    write!(line, " status={}", crate::records::rcode_text(rcode)).unwrap();
                }
                line.push_str(" elapsed=");
                write_elapsed_text(&mut line, summary.elapsed);
                if let Some(err) = summary.error {
                    line.push_str(" error=");
                    write_pretty_text(&mut line, err, false);
                }
            }
        }
        line
    }

    pub(super) fn render(&self, level: &str, tag: &str, msg: &str, fields: &Value) -> String {
        self.render_at(Timestamp::now(), level, tag, msg, fields)
    }

    fn render_at(
        &self,
        now: Timestamp,
        level: &str,
        tag: &str,
        msg: &str,
        fields: &Value,
    ) -> String {
        let fields = Fields::new(fields);
        match self.format {
            Format::Json => encoded(
                &Entry {
                    level,
                    ts: now.as_nanosecond() as f64 / 1e9,
                    logger: tag,
                    msg,
                    fields,
                },
                false,
            ),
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
                    line.push('\t');
                    line.push_str(&encoded(&fields, true));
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
    // Use the same Go Unicode version as policy expressions. The regex
    // crate's built-in categories may lag Go's strconv.IsPrint tables.
    static PRINT: LazyLock<crate::regexp::Patterns> =
        LazyLock::new(|| crate::regexp::compile([r"[\pL\pM\pN\pP\pS]"]).unwrap());
    PRINT.is_match(c.encode_utf8(&mut [0; 4]))
}

fn needs_no_quoting(value: &str, message: bool) -> bool {
    if value.is_empty() {
        return false;
    }
    if value.is_ascii() {
        return value.bytes().all(|b| {
            (0x20..=0x7e).contains(&b) && (message || !matches!(b, b' ' | b'=' | b'"' | b'\\'))
        });
    }
    value
        .chars()
        .all(|c| printable(c) && (message || !matches!(c, ' ' | '=' | '"' | '\\')))
}

fn write_pretty_text(out: &mut String, value: &str, message: bool) {
    if needs_no_quoting(value, message) {
        out.push_str(value);
    } else {
        quote(out, value.as_bytes());
    }
}

fn text(value: &str, message: bool) -> Cow<'_, str> {
    if needs_no_quoting(value, message) {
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
            "qclass" => class_mnemonic(n),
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
        let added = "\u{88f}\u{10940}\u{1faea}\u{323b0}";
        assert_eq!(text(added, true), added);
        assert_eq!(text("\u{1faea}\n", false), "\"\u{1faea}\\n\"");
        assert_eq!(text("\u{1faed}", false), r#""\U0001faed""#);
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
    #[test]
    fn compact_seconds_and_control_escapes() {
        use std::time::Duration;
        let logger = Config::default().prepare().unwrap();
        assert_eq!(logger.elapsed(Duration::from_millis(60_005)), "1m0.005s");
        assert_eq!(logger.elapsed(Duration::from_secs(3600)), "1h0m0s");
        assert_eq!(pretty("qclass", &json!(2)), "CS");
        assert_eq!(pretty("qclass", &json!(255)), "ANY");
        let logger = Config {
            format: "json".into(),
            ..Default::default()
        }
        .prepare()
        .unwrap();
        let fields =
            json!({"elapsed":logger.elapsed(Duration::from_nanos(123)), "error":"\x08\x0c\\b\\f"});
        let line = logger.render("info", "test", "summary", &fields);
        assert!(line.ends_with(r#""elapsed":0.000000123,"error":"\u0008\u000c\\b\\f"}"#));
    }

    #[test]
    #[ignore = "requires the stable Go toolchain"]
    fn log_printable_against_go() {
        let output = std::process::Command::new("go")
            .args([
                "run",
                "-mod=readonly",
                "./tests/testdata/logformat",
                "printable",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout.len(), char::MAX as usize + 1);
        let mut count = 0;
        let mut different = 0;
        for c in char::MIN..=char::MAX {
            count += 1;
            if u8::from(super::printable(c)) != output.stdout[c as usize] {
                if different < 4 {
                    eprintln!("log printable differs at U+{:04X}", c as u32);
                }
                different += 1;
            }
        }
        eprintln!("log printable: {count} Unicode scalars, {different} differences");
        assert_eq!(different, 0);
    }

    #[test]
    #[ignore = "requires the stable Go toolchain"]
    fn log_fields_against_go() {
        use std::io::Write;
        use std::process::{Command, Stdio};
        use std::time::Duration;

        let mut ns = vec![
            0,
            1,
            999,
            1000,
            1001,
            999_999,
            1_000_000,
            1_001_000,
            999_999_999,
            1_000_000_000,
            1_000_000_001,
            59_999_999_999,
            60_000_000_000,
            61_000_000_000,
            3_600_000_000_000,
            3_661_010_020_030,
            i64::MAX as u64,
        ];
        ns.extend((1..=256).flat_map(|n| [n * 123, n * 1_234_567_891, n * 10_000_000_000_003]));
        let mut cmd = Command::new("go")
            .args(["run", "-mod=readonly", "./tests/testdata/logformat"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        cmd.stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(&ns).unwrap())
            .unwrap();
        let go = cmd.wait_with_output().unwrap();
        assert!(
            go.status.success(),
            "{}",
            String::from_utf8_lossy(&go.stderr)
        );
        let mut lines = std::str::from_utf8(&go.stdout).unwrap().lines();
        let mut failures = 0;
        for format in ["pretty", "console", "json"] {
            let logger = Config {
                format: format.into(),
                ..Default::default()
            }
            .prepare()
            .unwrap();
            let mut compare = |v: Value| {
                let rendered = logger.render("info", "example", "summary", &v);
                let expected = lines.next().unwrap();
                let sep = match format {
                    "pretty" => " [INFO] ",
                    "console" => "\tINFO\t",
                    _ => ",\"logger\":",
                };
                let ours = rendered.split_once(sep).unwrap().1;
                let theirs = expected.split_once(sep).unwrap().1;
                if ours != theirs {
                    if failures < 12 {
                        eprintln!("{format} expected {theirs:?}, got {ours:?}");
                    }
                    failures += 1;
                }
            };
            for &n in &ns {
                compare(json!({"elapsed": logger.elapsed(Duration::from_nanos(n))}));
            }
            for c in [0, 1, 2, 3, 4, 254, 255, 65001] {
                compare(json!({"qclass":c}));
            }
            for text in ["\x08\x0c", "\0\t\n\r\x1f\"\\", "\\b\\f", "中文😀"] {
                compare(json!({"error":text}));
            }
            eprintln!(
                "{format}: {} records, {failures} cumulative mismatches",
                ns.len() + 12
            );
        }
        assert!(lines.next().is_none());
        assert_eq!(failures, 0);
    }

    #[test]
    fn direct_summary_matches_generic_render() {
        use std::time::Duration;
        let now = Timestamp::from_nanosecond(1_767_139_200_123_456_789).unwrap();
        let cases = [
            (
                "query_summary",
                "query summary",
                Summary {
                    id: 42,
                    client: Some("127.0.0.1".parse().unwrap()),
                    qname: "Example.COM.",
                    qtype: 1,
                    qclass: 1,
                    rcode: Some(0),
                    elapsed: Duration::from_micros(345),
                    error: None,
                },
            ),
            (
                "",
                "custom title\twith\ncontrol",
                Summary {
                    id: 7,
                    client: Some("2001:db8::1".parse().unwrap()),
                    qname: "a\\.b.test.",
                    qtype: 65400,
                    qclass: 2,
                    rcode: Some(16),
                    elapsed: Duration::from_millis(60_005),
                    error: Some("failed: \x08\x0c\0\t\n\r\x1f\"\\=中文😀"),
                },
            ),
            (
                "tag=1",
                "",
                Summary {
                    id: 999,
                    client: None,
                    qname: ".",
                    qtype: 28,
                    qclass: 255,
                    rcode: None,
                    elapsed: Duration::ZERO,
                    error: Some("context deadline exceeded"),
                },
            ),
            (
                "plain",
                "tiny",
                Summary {
                    id: 1,
                    client: None,
                    qname: "tiny.test.",
                    qtype: 0,
                    qclass: 65001,
                    rcode: Some(4094),
                    elapsed: Duration::from_nanos(123),
                    error: None,
                },
            ),
        ];
        for fmt in ["pretty", "console", "json"] {
            let logger = Config {
                format: fmt.into(),
                ..Default::default()
            }
            .prepare()
            .unwrap();
            for (tag, msg, summary) in &cases {
                let mut fields = json!({
                    "uqid": summary.id,
                    "qname": summary.qname,
                    "qtype": summary.qtype,
                    "qclass": summary.qclass,
                    "elapsed": logger.elapsed(summary.elapsed),
                });
                if let Some(ip) = summary.client {
                    fields["client"] = json!(ip);
                }
                if let Some(rcode) = summary.rcode {
                    fields["rcode"] = json!(rcode);
                }
                if let Some(err) = summary.error {
                    fields["error"] = json!(err);
                }
                let expected = logger.render_at(now, "info", tag, msg, &fields);
                let actual = logger.render_summary_at(now, tag, msg, summary);
                assert_eq!(actual, expected, "format={fmt} tag={tag:?} msg={msg:?}");
            }
        }
    }
}

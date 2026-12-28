//! Shared log sink. Configuration checking never opens an output file.
mod buffer;
pub mod query;
mod rotation;
use anyhow::{Result, ensure};
use jiff::Timestamp;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs::OpenOptions,
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

type Sink = Box<dyn Write + Send>;

struct LocalFile(std::fs::File);

impl Write for LocalFile {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.write(data)
    }
    fn flush(&mut self) -> io::Result<()> {
        if self.0.metadata()?.is_file() {
            self.0.sync_all()
        } else {
            self.0.flush()
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    level: String,
    file: String,
    format: String,
    production: Option<bool>,
    rotation: rotation::Config,
    buffer: Buffer,
    sampling: Sampling,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Buffer {
    enabled: bool,
    size: usize,
    flush_interval: Value,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Sampling {
    enabled: bool,
    initial: usize,
    thereafter: usize,
}
impl Default for Sampling {
    fn default() -> Self {
        Self {
            enabled: true,
            initial: 10,
            thereafter: 100,
        }
    }
}

impl Config {
    pub fn prepare(mut self) -> Result<Logger> {
        self.level.make_ascii_lowercase();
        let minimum = match self.level.as_str() {
            "debug" => Level::Debug,
            "info" | "" => Level::Info,
            "warn" => Level::Warn,
            "error" => Level::Error,
            "dpanic" | "panic" | "fatal" => Level::Off,
            _ => anyhow::bail!("invalid log.level"),
        };
        let format = match self.format.as_str() {
            "" => match self.production {
                Some(true) => Format::Json,
                Some(false) => Format::Console,
                None => Format::Pretty,
            },
            "pretty" => Format::Pretty,
            "console" => Format::Console,
            "json" => Format::Json,
            _ => anyhow::bail!("invalid log.format"),
        };
        let sampling = &mut self.sampling;
        if sampling.initial == 0 {
            sampling.initial = 10;
        }
        if sampling.thereafter == 0 {
            sampling.thereafter = 100;
        }
        let r = &mut self.rotation;
        let b = &mut self.buffer;
        ensure!(
            r.max_size <= 1 << 20 && r.max_age <= 36500,
            "invalid log.rotation"
        );
        if r.max_size == 0 {
            r.max_size = 5;
        }
        if r.max_backups == 0 {
            r.max_backups = 2;
        }
        ensure!(b.size <= 65536, "invalid log.buffer.size");
        if b.size == 0 {
            b.size = 64;
        }
        ensure!(
            !r.enabled || !b.enabled || b.size as u64 <= r.max_size * 1024,
            "log.buffer.size exceeds rotation limit"
        );
        let interval = match &b.flush_interval {
            Value::Null => Duration::ZERO,
            Value::Number(n) => Duration::from_nanos(
                n.as_u64()
                    .ok_or_else(|| anyhow::anyhow!("invalid log flush interval"))?,
            ),
            Value::String(t) => duration(t)?,
            _ => anyhow::bail!("invalid log flush interval"),
        };
        let interval = if interval.is_zero() {
            Duration::from_secs(1)
        } else {
            interval
        };
        ensure!(
            interval >= Duration::from_millis(1) && interval.as_nanos() <= i64::MAX as u128,
            "invalid log flush interval"
        );
        let path = local_path(&self.file)?;
        let file = !matches!(path.as_str(), "" | "stderr" | "stdout");
        ensure!(
            file || (!b.enabled && !r.enabled),
            "rotation and buffering require a local file"
        );
        Ok(Logger {
            minimum,
            zone: jiff::tz::TimeZone::system(),
            format,
            sampling: self.sampling,
            file,
            pending: Mutex::new(Some((path, self.rotation, self.buffer, interval))),
            output: OnceLock::new(),
            sampled: Mutex::new(HashMap::new()),
        })
    }
}

// Go durations allow repeated units and a fraction without an integer part.
// Each segment is converted to nanoseconds independently before addition.
fn duration(text: &str) -> Result<Duration> {
    let negative = text.starts_with('-');
    let mut rest = text.strip_prefix(['+', '-']).unwrap_or(text);
    if rest == "0" {
        return Ok(Duration::ZERO);
    }
    ensure!(!rest.is_empty(), "missing duration");
    let part = regex::Regex::new(r"^([0-9]*)(?:\.([0-9]*))?(ms|us|µs|μs|ns|s|m|h)")?;
    let mut nanos = 0u128;
    while !rest.is_empty() {
        let c = part
            .captures(rest)
            .ok_or_else(|| anyhow::anyhow!("invalid duration"))?;
        let whole = &c[1];
        let fraction = c.get(2).map_or("", |m| m.as_str());
        ensure!(
            !whole.is_empty() || !fraction.is_empty(),
            "missing duration digits"
        );
        let unit: u128 = match &c[3] {
            "h" => 3_600_000_000_000,
            "m" => 60_000_000_000,
            "s" => 1_000_000_000,
            "ms" => 1_000_000,
            "ns" => 1,
            _ => 1_000,
        };
        if !whole.is_empty() {
            nanos += u128::from(whole.parse::<u64>()?) * unit;
        }
        // Compute floor(unit * 0.fraction) without overflowing on long inputs.
        let mut value = 0;
        for digit in fraction.bytes().rev() {
            value = (value + u128::from(digit - b'0') * unit) / 10;
        }
        nanos += value;
        ensure!(nanos <= i64::MAX as u128, "duration overflow");
        rest = &rest[c[0].len()..];
    }
    ensure!(!negative || nanos == 0, "negative log flush interval");
    Ok(Duration::from_nanos(nanos as u64))
}

fn local_path(path: &str) -> Result<String> {
    if path.starts_with('/') || path.is_empty() {
        return Ok(path.into());
    }
    let path = if let Some(rest) = path.strip_prefix("file:") {
        let path = rest
            .strip_prefix("//localhost/")
            .map(|_| &rest[11..])
            .or_else(|| rest.strip_prefix("//"))
            .unwrap_or(rest);
        ensure!(path.starts_with('/'), "invalid local log.file URL");
        path
    } else {
        ensure!(
            !path.split('/').next().unwrap().contains(':'),
            "unknown log.file scheme"
        );
        path
    };
    ensure!(
        !path.contains(['?', '#']) && crate::http::valid_encoding(path),
        "invalid log.file URL"
    );
    let decoded = percent_encoding::percent_decode_str(path).decode_utf8()?;
    ensure!(!decoded.contains('\0'), "invalid log.file");
    Ok(decoded.into_owned())
}

enum Format {
    Pretty,
    Console,
    Json,
}

#[derive(Clone, Copy, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Debug,
    Info,
    Warn,
    Error,
    Off,
}

enum Output {
    Direct(Sink),
    Buffered(buffer::Buffer),
    Closed,
}

type Settings = (String, rotation::Config, Buffer, Duration);
type Counters = HashMap<(Level, &'static str), (Instant, usize)>;

pub struct Logger {
    minimum: Level,
    zone: jiff::tz::TimeZone,
    format: Format,
    sampling: Sampling,
    pub file: bool,
    pending: Mutex<Option<Settings>>,
    output: OnceLock<Mutex<Output>>,
    sampled: Mutex<Counters>,
}

impl Logger {
    pub fn start(&self) -> Result<()> {
        let (path, rotation, buffer, interval) = self.pending.lock().unwrap().take().unwrap();
        let sink: Sink = match path.as_str() {
            "" | "stderr" => Box::new(io::stderr()),
            "stdout" => Box::new(io::stdout()),
            _ if rotation.enabled => Box::new(rotation::Output::new(path.into(), rotation)?),
            _ => Box::new(LocalFile(
                OpenOptions::new()
                    .append(true)
                    .create(true)
                    .mode(0o600)
                    .open(path)?,
            )),
        };
        let out = if buffer.enabled {
            Output::Buffered(buffer::Buffer::new(sink, buffer.size * 1024, interval)?)
        } else {
            Output::Direct(sink)
        };
        self.output.set(Mutex::new(out)).ok().unwrap();
        Ok(())
    }

    pub fn close(&self) -> io::Result<()> {
        if let Some(out) = self.output.get() {
            match std::mem::replace(&mut *out.lock().unwrap(), Output::Closed) {
                Output::Direct(mut sink) => sink.flush()?,
                Output::Buffered(mut b) => b.close()?,
                Output::Closed => (),
            }
        }
        Ok(())
    }

    pub fn elapsed(&self, duration: Duration) -> Value {
        match self.format {
            Format::Json => json!(duration.as_secs_f64()),
            _ => json!(format!("{duration:?}")),
        }
    }

    pub fn enabled(&self, level: Level) -> bool {
        level >= self.minimum
    }

    // Only warnings/errors with fixed, non-sensitive messages are sampled.
    pub fn event(
        &self,
        level: Level,
        tag: &str,
        msg: &'static str,
        fields: impl FnOnce() -> Value,
    ) {
        if !self.enabled(level) {
            return;
        }
        if self.sampling.enabled && matches!(level, Level::Warn | Level::Error) {
            let mut counts = self.sampled.lock().unwrap();
            let now = Instant::now();
            let (start, count) = counts.entry((level, msg)).or_insert((now, 0));
            if now.duration_since(*start) >= Duration::from_secs(1) {
                *start = now;
                *count = 0;
            }
            *count += 1;
            if *count > self.sampling.initial
                && !(*count - self.sampling.initial).is_multiple_of(self.sampling.thereafter)
            {
                return;
            }
        }
        self.emit(level, tag, msg, fields());
    }

    pub fn emit(&self, level: Level, tag: &str, msg: &str, mut fields: Value) {
        if !self.enabled(level) {
            return;
        }
        let Some(output) = self.output.get() else {
            return;
        };
        let now = Timestamp::now();
        let level = match level {
            Level::Debug => "debug",
            Level::Info => "info",
            Level::Warn => "warn",
            Level::Error => "error",
            Level::Off => return,
        };
        let mut line = match self.format {
            Format::Json => {
                fields["level"] = json!(level);
                fields["ts"] = json!(now.as_nanosecond() as f64 / 1e9);
                fields["msg"] = json!(msg);
                if !tag.is_empty() {
                    fields["logger"] = json!(tag);
                }
                fields.to_string()
            }
            Format::Console => format!(
                "{}\t{}\t{}\t{}\t{}",
                now.to_zoned_datetime(self.zone.clone())
                    .strftime("%Y-%m-%dT%H:%M:%S%.3f%:z"),
                level.to_ascii_uppercase(),
                text(tag, true),
                text(msg, true),
                fields
            ),
            Format::Pretty => {
                let mut line = format!(
                    "{} [{}]",
                    self.zone.to_datetime(now).strftime("%Y-%m-%d %H:%M:%S%.3f"),
                    level.to_ascii_uppercase()
                );
                if !tag.is_empty() {
                    line.push_str(&format!(" [{}]", text(tag, false)));
                }
                line.push(' ');
                line.push_str(&text(msg, true));
                if let Some(map) = fields.as_object() {
                    for (key, value) in map {
                        let label = match key.as_str() {
                            "qname" => "domain",
                            "qtype" => "type",
                            "qclass" => "class",
                            "rcode" => "status",
                            "upstream_tag" => "upstream",
                            _ => key,
                        };
                        line.push_str(&format!(" {label}={}", pretty(key, value)));
                    }
                }
                line
            }
        };
        line.push('\n');
        let mut out = output.lock().unwrap();
        match &mut *out {
            Output::Direct(writer) => {
                if let Err(e) = writer.write_all(line.as_bytes()) {
                    let _ = writeln!(io::stderr(), "log write failed: {e}");
                }
            }
            Output::Buffered(b) => b.push(line.as_bytes()),
            Output::Closed => (),
        }
    }
}

fn text(value: &str, message: bool) -> String {
    if value.is_empty()
        || value.chars().any(|c| {
            c.is_control()
                || (!message && matches!(c, ' ' | '=' | '"'))
                || (!message && c == char::from(92))
        })
    {
        json!(value).to_string()
    } else {
        value.to_string()
    }
}

fn pretty(key: &str, value: &Value) -> String {
    if let Some(s) = value.as_str() {
        return text(s, false);
    }
    if let Some(n) = value.as_u64().and_then(|v| u16::try_from(v).ok()) {
        let mnemonic = match key {
            "qtype" => domain::base::iana::Rtype::from_int(n).to_mnemonic_str(),
            "qclass" => domain::base::iana::Class::from_int(n).to_mnemonic_str(),
            "rcode" => domain::base::iana::OptRcode::masked_from_int(n).to_mnemonic_str(),
            _ => None,
        };
        if let Some(name) = mnemonic {
            return name.into();
        }
    }
    value.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn file_config_validation_and_sampling() {
        assert_eq!(duration("-0s").unwrap(), Duration::ZERO);
        assert!(duration("+-0").is_err());
        assert!(duration("-1ms").is_err());
        assert_eq!(duration(".5s").unwrap(), Duration::from_millis(500));
        assert_eq!(duration("500ms500ms").unwrap(), Duration::from_secs(1));
        assert_eq!(duration("1s1m").unwrap(), Duration::from_secs(61));
        assert!(duration("9223372036854775807ns1ns").is_err());
        assert_eq!(pretty("qtype", &json!(65400)), "65400");
        assert_eq!(pretty("qclass", &json!(65400)), "65400");
        assert_eq!(pretty("rcode", &json!(0)), "NOERROR");
        for bad in [
            "buffer: {flush_interval: PT1S}",
            "format: unknown",
            "rotation: {enabled: true}",
            "buffer: {enabled: true}",
            "buffer: {flush_interval: 1us}",
            "file: file://remote/name",
            "file: stderr\nrotation: {enabled: true}",
            "file: log.txt\nrotation: {enabled: true, max_size: 1}\nbuffer: {enabled: true, size: 1025}",
        ] {
            assert!(
                serde_yaml_ng::from_str::<Config>(bad)
                    .unwrap()
                    .prepare()
                    .is_err(),
                "{bad}"
            );
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.log");
        let cfg = format!(
            "file: file://localhost{}\nformat: json\nlevel: debug\nsampling: {{initial: 2, thereafter: 3}}\nbuffer: {{enabled: true, size: 1, flush_interval: 5s}}",
            path.display()
        );
        let log = serde_yaml_ng::from_str::<Config>(&cfg)
            .unwrap()
            .prepare()
            .unwrap();
        assert!(!path.exists());
        log.start().unwrap();
        for n in 1..=8 {
            log.event(Level::Debug, "debug", "test", || json!({"n":n}));
            log.event(Level::Warn, "a", "test", || json!({"n":n}));
            log.event(Level::Info, "b", "test", || json!({"n":n}));
        }
        log.close().unwrap();
        log.event(Level::Info, "b", "closed", || json!({}));
        let records: Vec<Value> = fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(records.len(), 20);
        assert_eq!(records.iter().filter(|r| r["level"] == "debug").count(), 8);
        assert_eq!(
            records
                .iter()
                .filter(|r| r["level"] == "warn")
                .map(|r| r["n"].as_u64().unwrap())
                .collect::<Vec<_>>(),
            [1, 2, 5, 8]
        );
    }

    #[test]
    fn gzip_rotation_and_strict_retention() {
        use std::{io::Read, os::unix::fs::symlink};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.log");
        let other = dir.path().join("test.log.mosdns-not-a-date");
        fs::write(&other, "keep").unwrap();
        let old = dir
            .path()
            .join("test.log.mosdns-20010101T000000.123456789Z");
        fs::write(&old, "old").unwrap();
        symlink(&other, &path).unwrap();
        let build = || {
            rotation::Output::new(
                path.clone(),
                rotation::Config {
                    enabled: true,
                    max_size: 1,
                    max_age: 3,
                    max_backups: 1,
                    compress: true,
                },
            )
        };
        assert!(build().is_err());
        fs::remove_file(&path).unwrap();
        let mut file = build().unwrap();
        assert!(!old.exists());
        for b in *b"abc" {
            file.write_all(&vec![b; 700000]).unwrap();
        }
        file.flush().unwrap();
        let backups: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| {
                let p = e.unwrap().path();
                (p.extension()? == "gz").then_some(p)
            })
            .collect();
        assert_eq!(backups.len(), 1);
        let mut data = Vec::new();
        flate2::read::GzDecoder::new(fs::File::open(&backups[0]).unwrap())
            .read_to_end(&mut data)
            .unwrap();
        assert_eq!(data, vec![b'b'; 700000]);
        assert_eq!(fs::read(&path).unwrap(), vec![b'c'; 700000]);
        assert_eq!(fs::read_to_string(&other).unwrap(), "keep");
    }
}

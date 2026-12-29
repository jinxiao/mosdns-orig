//! Shared log sink. Configuration checking never opens an output file.
mod buffer;
mod destination;
use destination::Destination;
mod dns;
mod format;
mod lifecycle;
pub use lifecycle::Startup;
pub mod query;
mod rotation;
use anyhow::{Result, ensure};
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
        let minimum = match crate::case::lower(&self.level).as_ref() {
            "debug" => Level::Debug,
            "info" | "" => Level::Info,
            "warn" | "warning" => Level::Warn,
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
        ensure!(
            sampling.initial <= isize::MAX as usize && sampling.thereafter <= isize::MAX as usize,
            "invalid log.sampling"
        );
        if sampling.initial == 0 {
            sampling.initial = 10;
        }
        if sampling.thereafter == 0 {
            sampling.thereafter = 100;
        }
        let r = &mut self.rotation;
        let b = &mut self.buffer;
        ensure!(
            r.max_size <= 1 << 20 && r.max_age <= 36500 && r.max_backups <= isize::MAX as usize,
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
        let path = Destination::parse(&self.file)?;
        let file = matches!(path, Destination::File(_));
        ensure!(
            file || (!b.enabled && !r.enabled),
            "rotation and buffering require a local file"
        );
        Ok(Logger {
            minimum,
            zone: crate::local_time::zone().clone(),
            format,
            sampling: self.sampling,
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
    const LIMIT: u64 = 1 << 63;
    let mut nanos = 0u64;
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
        let unit: u64 = match &c[3] {
            "h" => 3_600_000_000_000,
            "m" => 60_000_000_000,
            "s" => 1_000_000_000,
            "ms" => 1_000_000,
            "ns" => 1,
            _ => 1_000,
        };
        let count = if whole.is_empty() {
            0
        } else {
            whole.parse::<u64>()?
        };
        ensure!(count <= LIMIT / unit, "duration overflow");
        // time.ParseDuration retains a bounded decimal prefix, then multiplies
        // by a floating-point factor. Rounding can cross the 1 ms minimum.
        let mut digits = 0u64;
        let mut scale = 1.0;
        for digit in fraction.bytes() {
            let Some(next) = digits
                .checked_mul(10)
                .and_then(|v| v.checked_add(u64::from(digit - b'0')))
            else {
                break;
            };
            if next > LIMIT {
                break;
            }
            digits = next;
            scale *= 10.0;
        }
        let segment = count * unit + (digits as f64 * (unit as f64 / scale)) as u64;
        ensure!(segment <= LIMIT, "duration overflow");
        // The Go accumulator is unsigned. Two exact 2^63 segments sum to zero.
        nanos = nanos.wrapping_add(segment);
        ensure!(nanos <= LIMIT, "duration overflow");
        rest = &rest[c[0].len()..];
    }
    ensure!(!negative || nanos == 0, "negative log flush interval");
    ensure!(nanos < LIMIT, "duration overflow");
    Ok(Duration::from_nanos(nanos))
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

type Settings = (Destination, rotation::Config, Buffer, Duration);
type Counters = HashMap<(Level, &'static str), (Instant, usize)>;

pub struct Logger {
    minimum: Level,
    zone: jiff::tz::TimeZone,
    format: Format,
    sampling: Sampling,
    pending: Mutex<Option<Settings>>,
    output: OnceLock<Mutex<Output>>,
    sampled: Mutex<Counters>,
}

impl Logger {
    pub fn start(&self) -> Result<()> {
        let (path, rotation, buffer, interval) = self.pending.lock().unwrap().take().unwrap();
        let sink: Sink = match path {
            Destination::Stderr => Box::new(io::stderr()),
            Destination::Stdout => Box::new(io::stdout()),
            Destination::Unregistered => anyhow::bail!("unregistered log.file scheme"),
            Destination::File(path) if rotation.enabled => {
                Box::new(rotation::Output::new(path, rotation)?)
            }
            Destination::File(path) => Box::new(LocalFile(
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
            Format::Json => json!(duration.as_nanos() as f64 / 1e9),
            _ if duration.is_zero() => json!("0s"),
            _ if duration.as_secs() < 60 => json!(format!("{duration:?}")),
            _ => {
                let seconds = duration.as_secs();
                let minutes = seconds / 60;
                let mut text = if minutes >= 60 {
                    format!("{}h{}m", minutes / 60, minutes % 60)
                } else {
                    format!("{minutes}m")
                };
                use std::fmt::Write;
                write!(text, "{}", seconds % 60).unwrap();
                if duration.subsec_nanos() != 0 {
                    write!(text, ".{:09}", duration.subsec_nanos()).unwrap();
                    text.truncate(text.trim_end_matches('0').len());
                }
                text.push('s');
                Value::String(text)
            }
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

    pub fn emit(&self, level: Level, tag: &str, msg: &str, fields: Value) {
        if !self.enabled(level) {
            return;
        }
        let level = match level {
            Level::Debug => "debug",
            Level::Info => "info",
            Level::Warn => "warn",
            Level::Error => "error",
            Level::Off => return,
        };
        self.write_line(self.render(level, tag, msg, &fields));
    }

    fn write_line(&self, mut line: String) {
        let Some(output) = self.output.get() else {
            return;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn duration_rounding_and_limit() {
        for input in [
            "0.0009999999999999999999s",
            ".9999999999999999999ms",
            "999999.99999999999999999999ns",
        ] {
            assert_eq!(
                duration(input).unwrap(),
                Duration::from_millis(1),
                "{input}"
            );
        }
        assert_eq!(
            duration(".0000000009999999999999999999s").unwrap(),
            Duration::from_nanos(1)
        );
        assert_eq!(
            duration("9223372036854775808ns9223372036854775808ns").unwrap(),
            Duration::ZERO
        );
        assert_eq!(
            duration("2562047h47m16.854775807s").unwrap(),
            Duration::from_nanos(i64::MAX as u64)
        );
        for input in [
            "9223372036854775807.999999999999999999ns",
            "9223372036854775809ns",
            "9223372036854775808ns1ns",
        ] {
            assert!(duration(input).is_err(), "{input}");
        }
    }

    #[test]
    fn level_aliases() {
        for (name, expected) in [
            ("WARNING", Level::Warn),
            ("Warnİng", Level::Warn),
            ("İNFO", Level::Info),
        ] {
            let config = Config {
                level: name.to_owned(),
                ..Config::default()
            };
            assert!(config.prepare().unwrap().minimum == expected);
        }
    }

    #[test]
    fn file_config_validation_and_sampling() {
        assert_eq!(duration("-0s").unwrap(), Duration::ZERO);
        assert!(duration("+-0").is_err());
        assert!(duration("-1ms").is_err());
        assert_eq!(duration(".5s").unwrap(), Duration::from_millis(500));
        assert_eq!(duration("500ms500ms").unwrap(), Duration::from_secs(1));
        assert_eq!(duration("1s1m").unwrap(), Duration::from_secs(61));
        assert!(duration("9223372036854775807ns1ns").is_err());
        assert_eq!(format::pretty("qtype", &json!(65400)), "65400");
        assert_eq!(format::pretty("qclass", &json!(65400)), "65400");
        assert_eq!(format::pretty("rcode", &json!(0)), "NOERROR");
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
    fn rotation_preserves_filename_bytes() {
        use std::{ffi::OsStr, io::Read, os::unix::ffi::OsStrExt};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(OsStr::from_bytes(b"log\xff"));
        let unrelated = dir.path().join(OsStr::from_bytes(
            b"log\xfe.mosdns-20000101T000000.000000000Z",
        ));
        fs::write(&unrelated, b"unrelated").unwrap();
        let mut sink = rotation::Output::new(
            path.clone(),
            rotation::Config {
                enabled: true,
                max_size: 1,
                max_backups: 1,
                compress: true,
                ..Default::default()
            },
        )
        .unwrap();
        for b in [1, 2, 3] {
            sink.write_all(&vec![b; 600_000]).unwrap();
        }
        sink.flush().unwrap();
        let backup = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| {
                p.file_name()
                    .unwrap()
                    .as_bytes()
                    .starts_with(b"log\xff.mosdns-")
            })
            .collect::<Vec<_>>();
        assert_eq!(backup.len(), 1);
        assert_eq!(backup[0].extension().unwrap(), "gz");
        let mut data = Vec::new();
        flate2::read::GzDecoder::new(fs::File::open(&backup[0]).unwrap())
            .read_to_end(&mut data)
            .unwrap();
        assert_eq!(data, vec![2; 600_000]);
        assert_eq!(fs::read(path).unwrap(), vec![3; 600_000]);
        assert_eq!(fs::read(unrelated).unwrap(), b"unrelated");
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

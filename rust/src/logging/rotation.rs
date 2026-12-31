//! Single-owner file rotation. Only exact, regular backup files are eligible
//! for retention. Never follow a symlink or publish an unfinished gzip.
use flate2::{Compression, write::GzEncoder};
use jiff::{Timestamp, civil::DateTime, tz::TimeZone};
use nix::libc;
use rustix::fs::{CWD, RenameFlags, renameat_with};
use serde::Deserialize;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Config {
    pub enabled: bool,
    pub max_size: u64,
    pub max_backups: usize,
    pub max_age: u32,
    pub compress: bool,
}

const FLAGS: i32 = libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY;
const FORMAT: &str = "%Y%m%dT%H%M%S%.9fZ";

pub(super) struct Output {
    path: PathBuf,
    config: Config,
    file: Option<File>,
    size: u64,
    last: i128,
}

fn regular(file: File) -> io::Result<File> {
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("rotating log requires a regular file"));
    }
    Ok(file)
}

fn same(path: &Path, file: &File) -> io::Result<bool> {
    let opened = file.metadata()?;
    let current = match path.symlink_metadata() {
        Ok(v) => v,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    Ok(current.ino() == opened.ino() && current.dev() == opened.dev())
}

fn compress(path: &Path) -> io::Result<()> {
    let mut source = regular(
        OpenOptions::new()
            .read(true)
            .custom_flags(FLAGS)
            .open(path)?,
    )?;
    let mut temp = path.as_os_str().to_owned();
    let mut target = temp.clone();
    target.push(".gz");
    temp.push(".gz.tmp");
    let dst = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    let result = (|| {
        let mut enc = GzEncoder::new(dst, Compression::fast());
        io::copy(&mut source, &mut enc)?;
        let file = enc.finish()?;
        file.sync_all()?;
        if !same(Path::new(&temp), &file)? {
            return Err(io::Error::other("temporary log changed"));
        }
        fs::hard_link(&temp, &target)
    })();
    fs::remove_file(&temp)?;
    result?;
    if same(path, &source)? {
        fs::remove_file(path)?;
    }
    Ok(())
}

impl Output {
    pub fn new(path: PathBuf, config: Config) -> io::Result<Self> {
        let mut output = Self {
            path,
            config,
            file: None,
            size: 0,
            last: 0,
        };
        output.open()?;
        output.prune()?;
        Ok(output)
    }

    fn open(&mut self) -> io::Result<()> {
        let file = regular(
            OpenOptions::new()
                .append(true)
                .create(true)
                .mode(0o600)
                .custom_flags(FLAGS)
                .open(&self.path)?,
        )?;
        self.size = file.metadata()?.len();
        self.file = Some(file);
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        let file = self.file.take().unwrap();
        if !same(&self.path, &file)? {
            return Ok(());
        }
        self.last = Timestamp::now().as_nanosecond().max(self.last + 1);
        let stamp = Timestamp::from_nanosecond(self.last).map_err(io::Error::other)?;
        let mut backup = self.path.as_os_str().to_owned();
        backup.push(format!(".mosdns-{}", stamp.strftime(FORMAT)));
        let backup = PathBuf::from(backup);
        renameat_with(CWD, &self.path, CWD, &backup, RenameFlags::NOREPLACE)?;
        drop(file);
        if let Err(e) = self.prune() {
            let _ = writeln!(io::stderr(), "log retention failed: {e}");
        }
        if self.config.compress
            && let Err(e) = compress(&backup)
        {
            let _ = writeln!(io::stderr(), "log compression failed: {e}");
        }
        Ok(())
    }

    fn prune(&mut self) -> io::Result<()> {
        let dir = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let base = self
            .path
            .file_name()
            .ok_or_else(|| io::Error::other("invalid log filename"))?;
        let mut prefix = base.to_owned();
        prefix.push(".mosdns-");
        let mut backups = Vec::new();
        for item in fs::read_dir(dir)? {
            let entry = item?;
            let name = entry.file_name();
            let Some(suffix) = name
                .as_bytes()
                .strip_prefix(prefix.as_bytes())
                .and_then(|bytes| std::str::from_utf8(bytes).ok())
            else {
                continue;
            };
            if !entry.file_type()?.is_file() {
                continue;
            }
            let stamp = suffix
                .strip_suffix(".gz.tmp")
                .or_else(|| suffix.strip_suffix(".gz"))
                .unwrap_or(suffix);
            let Ok(date) = DateTime::strptime(FORMAT, stamp) else {
                continue;
            };
            if date.strftime(FORMAT).to_string() != stamp {
                continue;
            }
            let mut original = prefix.clone();
            original.push(stamp);
            let original = dir.join(original);
            if suffix.ends_with(".tmp")
                || (suffix.ends_with(".gz")
                    && original.symlink_metadata().is_ok_and(|m| m.is_file()))
            {
                fs::remove_file(entry.path())?;
                continue;
            }
            let Ok(date) = TimeZone::UTC.to_timestamp(date) else {
                continue;
            };
            let nanos = date.as_nanosecond();
            self.last = self.last.max(nanos);
            backups.push((nanos, entry.path()));
        }
        backups.sort_unstable();
        let cutoff =
            Timestamp::now().as_nanosecond() - i128::from(self.config.max_age) * 86_400_000_000_000;
        for (i, (time, path)) in backups.into_iter().rev().enumerate() {
            if i >= self.config.max_backups || (self.config.max_age != 0 && time <= cutoff) {
                fs::remove_file(path)?;
            }
        }
        Ok(())
    }
}

impl Write for Output {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        loop {
            if self.file.is_none() {
                self.open()?;
            }
            if self.size == 0
                || self.size.saturating_add(data.len() as u64) <= self.config.max_size << 20
            {
                break;
            }
            self.rotate()?;
        }
        let file = self.file.as_mut().unwrap();
        if let Err(e) = file.write_all(data) {
            self.file = None;
            return Err(e);
        }
        self.size += data.len() as u64;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.as_mut().map_or(Ok(()), |f| f.sync_all())
    }
}

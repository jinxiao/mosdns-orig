//! Configuration discovery, conversion, and command-line options.
use anyhow::{Context, Result, bail, ensure};
use serde::de::DeserializeOwned;
use serde_yaml_ng::Value;
use std::{fs, io::Write, path::Path};

const HELP: &str = "mosdns-rust
  start [-c FILE] [-d DIR] [--cpu N]
  config check [-c FILE]
  config gen FILE
  config conv -i INPUT -o OUTPUT
  probe {conn-reuse|idle-timeout|pipeline} {tcp|tls}://HOST[:PORT]
  version";

fn format(path: &str) -> String {
    Path::new(path)
        .extension()
        .and_then(|v| v.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase()
}

pub fn read<T: DeserializeOwned>(path: &str) -> Result<T> {
    let data = fs::read_to_string(path).with_context(|| format!("read {path}"))?;
    match format(path).as_str() {
        "toml" => toml::from_str(&data).with_context(|| format!("parse TOML {path}")),
        "json" => serde_json::from_str(&data).with_context(|| format!("parse JSON {path}")),
        // Preserve support for explicit YAML configuration paths without an extension.
        _ => serde_yaml_ng::from_str(&data).with_context(|| format!("parse YAML {path}")),
    }
}

fn write(path: &str, value: Value, replace: bool) -> Result<()> {
    ensure!(value.is_mapping(), "expected a configuration map");
    let data = match format(path).as_str() {
        "" if replace => serde_yaml_ng::to_string(&value)?,
        "yaml" | "yml" => serde_yaml_ng::to_string(&value)?,
        "toml" => toml::to_string_pretty(&value)?,
        "json" => serde_json::to_string_pretty(&value)?,
        _ => bail!("expected a YAML, TOML or JSON output file"),
    };
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(!replace)
        .create(replace)
        .truncate(replace)
        .open(path)
        .with_context(|| format!("write {path}"))?;
    file.write_all(data.as_bytes())?;
    Ok(())
}

fn flags(args: &[String], mut set: impl FnMut(&str, &str) -> Result<()>) -> Result<()> {
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let (key, value) = if let Some(pair) = arg.split_once('=') {
            pair
        } else if arg.starts_with('-')
            && !arg.starts_with("--")
            && arg.len() > 2
            && arg.is_char_boundary(2)
        {
            arg.split_at(2)
        } else {
            (
                arg.as_str(),
                args.next().context("missing option value")?.as_str(),
            )
        };
        set(key, value)?;
    }
    Ok(())
}

#[derive(Default)]
pub struct Options {
    pub check: bool,
    pub file: String,
    pub dir: String,
    pub workers: usize,
}

impl Options {
    pub fn config(&self) -> &str {
        if self.file.is_empty() {
            for path in ["config.json", "config.toml", "config.yaml", "config.yml"] {
                if Path::new(path).is_file() {
                    return path;
                }
            }
            "config.yaml"
        } else {
            &self.file
        }
    }
}

pub fn parse(args: &[String]) -> Result<Option<Options>> {
    let mut options = Options::default();
    let rest = match args {
        [] => {
            println!("{HELP}");
            return Ok(None);
        }
        [cmd, ..] if cmd == "help" || args.iter().any(|s| s == "-h" || s == "--help") => {
            println!("{HELP}");
            return Ok(None);
        }
        [cmd, mode, addr] if cmd == "probe" => {
            crate::probe::run(mode, addr)?;
            return Ok(None);
        }
        [cmd] if cmd == "version" => {
            println!("mosdns-rust {}", env!("CARGO_PKG_VERSION"));
            return Ok(None);
        }
        [cmd, sub, path] if cmd == "config" && sub == "gen" => {
            write(
                path,
                serde_yaml_ng::from_str(include_str!("../examples/default.yaml"))?,
                true,
            )?;
            return Ok(None);
        }
        [cmd, sub, rest @ ..] if cmd == "config" && sub == "conv" => {
            let mut input = String::new();
            let mut output = String::new();
            flags(rest, |key, value| {
                match key {
                    "-i" | "--in" => input = value.into(),
                    "-o" | "--out" => output = value.into(),
                    _ => bail!("unknown conversion option {key}"),
                }
                Ok(())
            })?;
            ensure!(
                !input.is_empty() && !output.is_empty(),
                "config conv requires -i and -o"
            );
            write(&output, read(&input)?, false)?;
            return Ok(None);
        }
        [cmd, rest @ ..] if cmd == "start" => rest,
        [cmd, sub, rest @ ..] if cmd == "config" && sub == "check" => {
            options.check = true;
            rest
        }
        _ => bail!("{HELP}"),
    };
    flags(rest, |key, value| {
        match key {
            "-c" | "--config" => options.file = value.into(),
            "-d" | "--dir" if !options.check => options.dir = value.into(),
            "--cpu" if !options.check => options.workers = value.parse::<isize>()?.max(0) as usize,
            _ => bail!("unknown option {key}"),
        }
        Ok(())
    })?;
    Ok(Some(options))
}

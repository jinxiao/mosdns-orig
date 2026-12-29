//! Configuration discovery, conversion, and command-line options.
use anyhow::{Context, Result, bail, ensure};
use serde_yaml_ng::Value;
use std::{fs, io::Write, path::Path};

mod dotenv;
mod service;
pub(crate) mod settings;
use clap::{Arg, ArgMatches, Command, ValueHint};

fn format(path: &str) -> String {
    let path = Path::new(path);
    if let Some(name @ (".env" | ".dotenv")) = path.file_name().and_then(|v| v.to_str()) {
        return name[1..].to_string();
    }
    path.extension()
        .and_then(|v| v.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase()
}

pub fn is_dotenv(path: &str) -> bool {
    matches!(format(path).as_str(), "env" | "dotenv")
}

pub fn read(path: &str) -> Result<Value> {
    read_for(path, "")
}

fn read_for(path: &str, target: &str) -> Result<Value> {
    let ext = format(path);
    if matches!(ext.as_str(), "env" | "dotenv") {
        return dotenv::read(path, target).with_context(|| format!("read dotenv {path}"));
    }
    let data = fs::read_to_string(path).with_context(|| format!("read {path}"))?;
    match ext.as_str() {
        "toml" => toml::from_str(&data).with_context(|| format!("parse TOML {path}")),
        "json" => serde_json::from_str(&data).with_context(|| format!("parse JSON {path}")),
        // Preserve support for explicit YAML configuration paths without an extension.
        _ => yaml(&data).with_context(|| format!("parse YAML {path}")),
    }
}

// Resolve merges at parse time, while a plain << key can still be
// distinguished from quoted text. Keep Go's booleans and octal integers.
// Do not include a configuration excerpt in parser diagnostics.
pub(crate) fn yaml(data: &str) -> Result<Value> {
    let options = serde_saphyr::options! {
        // Long sequences can legitimately reuse the same scalar hundreds
        // of times. Keep the absolute alias, replay, byte and depth limits.
        budget: serde_saphyr::budget! { enforce_alias_anchor_ratio: false },
        strict_booleans: true,
        legacy_octal_numbers: true,
        with_snippet: false,
        non_finite_float_policy: serde_saphyr::NonFiniteFloatPolicy::PassThrough,
    };
    // Go checks duplicate keys before expanding merges, including quoted
    // or escaped spellings of the same key. Expansion consumes the << key.
    // An explicit !!merge tag can also mark an escaped quoted scalar.
    if data.contains("<<") || (data.contains('!') && data.contains('\\')) {
        let mut literal = options.clone();
        literal.merge_keys = serde_saphyr::MergeKeyPolicy::AsOrdinary;
        serde_saphyr::from_str_with_options::<Value>(data, literal)?;
    }
    Ok(serde_saphyr::from_str_with_options(data, options)?)
}

fn write(path: &str, mut value: Value, source: Option<&str>) -> Result<()> {
    let replace = source.is_none();
    let ext = format(path);
    let json = source.is_some_and(|path| format(path) == "json");
    if !replace {
        let target = match ext.as_str() {
            "yaml" | "yml" => settings::Target::Yaml,
            "toml" => settings::Target::Toml,
            _ => settings::Target::Other,
        };
        settings::prepare(&mut value, target, json)?;
    }
    ensure!(value.is_mapping(), "expected a configuration map");
    let data = match ext.as_str() {
        "" if replace => serde_yaml_ng::to_string(&value)?,
        "yaml" | "yml" if source.is_some_and(is_dotenv) => dotenv::yaml(&value)?,
        // Literal << keys must stay quoted when the output is read back.
        "yaml" | "yml" if !replace => serde_saphyr::to_string(&value)?,
        "yaml" | "yml" => serde_yaml_ng::to_string(&value)?,
        "toml" => toml::to_string_pretty(&value)?,
        "json" => serde_json::to_string_pretty(&value)?,
        "env" | "dotenv" => dotenv::encode(&value, json)?,
        _ => bail!("expected a YAML, TOML, JSON or dotenv output file"),
    };
    save(path, data.as_bytes(), source)
}

fn save(path: &str, data: &[u8], source: Option<&str>) -> Result<()> {
    let replace = source.is_none();
    // Converted files may contain values expanded from the environment.
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = fs::OpenOptions::new();
    if source.is_some_and(is_dotenv) {
        options.mode(0o600);
    }
    let mut file = options
        .write(true)
        .create_new(!replace)
        .create(replace)
        .truncate(replace)
        .open(path)
        .with_context(|| format!("write {path}"))?;
    file.write_all(data)?;
    Ok(())
}

#[derive(Default)]
pub struct Options {
    pub check: bool,
    pub as_service: bool,
    pub file: String,
    pub dir: String,
    pub workers: usize,
}

impl Options {
    pub fn config(&self) -> &str {
        if self.file.is_empty() {
            for path in [
                "config.json",
                "config.toml",
                "config.yaml",
                "config.yml",
                "config.dotenv",
                "config.env",
            ] {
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

// Keep help, completion and the actual command parser on one definition.
fn commands(descriptions: bool) -> Command {
    let help = |text: &'static str| if descriptions { text } else { "" };
    let cmd = |name: &'static str, text: &'static str| Command::new(name).about(help(text));
    let file = || {
        Arg::new("config")
            .short('c')
            .long("config")
            .value_name("FILE")
            .value_hint(ValueHint::FilePath)
            .help(help("Configuration file"))
    };
    let directory = || {
        Arg::new("dir")
            .short('d')
            .long("dir")
            .value_name("DIR")
            .value_hint(ValueHint::DirPath)
            .help(help("Working directory"))
    };
    let switch = |name: &'static str| {
        Arg::new(name)
            .long(name)
            .num_args(0..=1)
            .require_equals(true)
            .default_missing_value("true")
            .default_value("false")
            .value_parser(|s: &str| crate::scalar::boolean(s).ok_or("expected a boolean"))
    };
    let mut probe = cmd("probe", "Test a TCP or TLS DNS server");
    for (name, about) in [
        ("conn-reuse", "Check connection reuse"),
        ("pipeline", "Check query pipelining"),
        ("idle-timeout", "Measure server idle timeout"),
    ] {
        probe = probe.subcommand(
            cmd(name, about).arg(
                Arg::new("address")
                    .value_name("tcp://HOST[:PORT] or tls://HOST[:PORT]")
                    .required(true),
            ),
        );
    }
    let mut completion = cmd("completion", "Generate a shell completion script");
    for shell in ["bash", "zsh", "fish", "powershell"] {
        completion = completion.subcommand(
            Command::new(shell)
                .arg(switch("no-descriptions").help(help("Omit completion descriptions"))),
        );
    }
    let mut service = cmd("service", "Manage the mosdns system service").subcommand(
        cmd("install", "Install and enable the service")
            .arg(file())
            .arg(directory()),
    );
    for (name, about) in [
        ("start", "Start the service"),
        ("stop", "Stop the service"),
        ("restart", "Restart the service"),
        ("status", "Print the service status"),
        ("uninstall", "Disable and remove the service"),
    ] {
        service = service.subcommand(cmd(name, about));
    }
    Command::new("mosdns-rust")
        .args_override_self(true)
        .subcommand(
            cmd("start", "Start the DNS server")
                .arg(file())
                .arg(directory())
                .arg(
                    Arg::new("cpu")
                        .long("cpu")
                        .value_name("N")
                        .allow_hyphen_values(true)
                        .value_parser(|s: &str| {
                            crate::scalar::integer(s)
                                .and_then(|value| isize::try_from(value).ok())
                                .ok_or("expected an integer")
                        })
                        .help(help("Worker count")),
                )
                .arg(switch("as-service").hide(true)),
        )
        .subcommand(
            cmd("config", "Manage configurations")
                .subcommand(cmd("check", "Validate the configuration").arg(file()))
                .subcommand(
                    cmd("gen", "Write the default configuration").arg(
                        Arg::new("file")
                            .value_hint(ValueHint::FilePath)
                            .required(true),
                    ),
                )
                .subcommand(
                    cmd("conv", "Convert between YAML, JSON, TOML and dotenv")
                        .arg(
                            Arg::new("in")
                                .short('i')
                                .long("in")
                                .required(true)
                                .value_hint(ValueHint::FilePath),
                        )
                        .arg(
                            Arg::new("out")
                                .short('o')
                                .long("out")
                                .required(true)
                                .value_hint(ValueHint::FilePath),
                        ),
                ),
        )
        .subcommand(probe)
        .subcommand(service)
        .subcommand(completion)
        .subcommand(cmd("version", "Print version information"))
}

fn value<'a>(matches: &'a ArgMatches, key: &str) -> &'a str {
    matches.get_one::<String>(key).map_or("", String::as_str)
}

pub fn parse(args: &[String]) -> Result<Option<Options>> {
    let matches = match commands(true)
        .try_get_matches_from(std::iter::once("mosdns-rust").chain(args.iter().map(String::as_str)))
    {
        Ok(matches) => matches,
        Err(e) if e.kind() == clap::error::ErrorKind::DisplayHelp => {
            e.print()?;
            return Ok(None);
        }
        Err(e) => return Err(e.into()),
    };
    let mut options = Options::default();
    let Some((command, flags)) = matches.subcommand() else {
        commands(true).print_help()?;
        return Ok(None);
    };
    match command {
        "start" => {
            options.file = value(flags, "config").into();
            options.dir = value(flags, "dir").into();
            options.as_service = flags.get_flag("as-service");
            options.workers = flags
                .get_one::<isize>("cpu")
                .copied()
                .unwrap_or_default()
                .max(0) as usize;
            return Ok(Some(options));
        }
        "version" => println!("mosdns-rust {}", env!("CARGO_PKG_VERSION")),
        _ => {
            let Some((sub, opts)) = flags.subcommand() else {
                commands(true)
                    .find_subcommand_mut(command)
                    .unwrap()
                    .print_help()?;
                return Ok(None);
            };
            match command {
                "config" => match sub {
                    "check" => {
                        options.check = true;
                        options.file = value(opts, "config").into();
                        return Ok(Some(options));
                    }
                    "gen" => write(
                        value(opts, "file"),
                        serde_yaml_ng::from_str(include_str!("../examples/default.yaml"))?,
                        None,
                    )?,
                    "conv" => {
                        let source = value(opts, "in");
                        let target = value(opts, "out");
                        if is_dotenv(source) && is_dotenv(target) {
                            save(target, &dotenv::transcode(source)?, Some(source))?;
                        } else {
                            write(target, read_for(source, &format(target))?, Some(source))?;
                        }
                    }
                    _ => bail!("unknown config command"),
                },
                "probe" => crate::probe::run(sub, value(opts, "address"))?,
                "service" => {
                    if sub == "install" {
                        options.file = value(opts, "config").into();
                        options.dir = value(opts, "dir").into();
                    }
                    service::run(sub, options)?;
                }
                "completion" => {
                    let shell = sub
                        .parse::<clap_complete::Shell>()
                        .map_err(|_| anyhow::anyhow!("unsupported shell"))?;
                    let mut spec = commands(!opts.get_flag("no-descriptions"));
                    let mut output = Vec::new();
                    clap_complete::generate(shell, &mut spec, "mosdns-rust", &mut output);
                    std::io::stdout().write_all(&output)?;
                }
                _ => bail!("unknown command"),
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::parse;
    #[test]
    fn cpu_and_service_flags() {
        for (text, expected) in [
            ("1_0", 10),
            ("010", 8),
            ("0o10", 8),
            ("0b1_0", 2),
            ("0X_10", 16),
            ("-0x10", 0),
        ] {
            let opts = parse(&[
                "start".into(),
                "--cpu".into(),
                text.into(),
                "--as-service=T".into(),
            ])
            .unwrap()
            .unwrap();
            assert_eq!(opts.workers, expected);
            assert!(opts.as_service);
        }
        for bad in [
            "--cpu=08",
            "--cpu=",
            "--cpu=1__0",
            "--as-service=",
            "--as-service=on",
        ] {
            assert!(parse(&["start".into(), bad.into()]).is_err());
        }
    }
}

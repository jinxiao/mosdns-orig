//! Configuration discovery, conversion, and command-line options.
use anyhow::{Context, Result, bail, ensure};
use serde_yaml_ng::Value;
use std::{fs, io::Write, path::Path};

mod arguments;
pub(crate) use arguments::config_diagnostic;
mod complete;
mod dotenv;
pub use dotenv::replace_invalid;
mod help;
mod json;
mod service;
pub(crate) mod settings;
mod toml_output;
mod toml_time;
mod yaml;
use clap::{Arg, ArgMatches, Command, ValueHint};

pub fn build_version() -> &'static str {
    option_env!("MOSDNS_BUILD_VERSION").unwrap_or("dev/unknown")
}

// Viper checks input suffixes case-sensitively, including a leading
// dot in a filename such as .toml. For writes it treats a single
// leading dot as part of the filename and requires a separate suffix.
fn input_format(path: &str) -> &str {
    path.rsplit('/')
        .next()
        .and_then(|name| name.rsplit_once('.'))
        .map_or("", |(_, ext)| ext)
}

fn output_format(path: &str) -> Option<&str> {
    Path::new(path).extension()?.to_str()
}

// Formats listed by Viper without an encoder in the reference build.
fn missing_encoder(ext: &str) -> bool {
    matches!(
        ext,
        "properties" | "props" | "prop" | "hcl" | "tfvars" | "ini"
    )
}

pub fn is_dotenv(path: &str) -> bool {
    matches!(input_format(path), "env" | "dotenv")
}

pub fn read(path: &str) -> Result<Value> {
    read_for(path, "")
}

fn read_for(path: &str, target: &str) -> Result<Value> {
    let ext = input_format(path);
    if matches!(ext, "env" | "dotenv") {
        return dotenv::read(path, target).with_context(|| format!("read dotenv {path}"));
    }
    if ext == "json" {
        let data = fs::read(path).with_context(|| format!("read {path}"))?;
        return json::read(data).with_context(|| format!("parse JSON {path}"));
    }
    ensure!(
        matches!(ext, "toml" | "yaml" | "yml"),
        "unsupported configuration file extension"
    );
    if ext == "toml" {
        let data = fs::read_to_string(path).with_context(|| format!("read {path}"))?;
        ensure!(
            !data.starts_with('\u{feff}'),
            "unexpected TOML byte order mark"
        );
        return toml_time::read(&data, target).with_context(|| format!("parse TOML {path}"));
    }
    let data = fs::read(path).with_context(|| format!("read {path}"))?;
    let data = yaml::decode(data).with_context(|| format!("decode YAML {path}"))?;
    yaml::parse(&data, target).with_context(|| format!("parse YAML {path}"))
}

#[cfg(test)]
pub(crate) fn yaml(data: &str) -> Result<Value> {
    yaml::parse(data, "")
}

// Preserve the reference generator's indentation, ordering and quoting.
// Conversions always serialize the supplied settings.
const DEFAULT_YAML: &str = include_str!("../examples/default.yaml");
const DEFAULT_TOML: &str = include_str!("../examples/default.toml");

fn write(path: &str, mut value: Value, source: Option<&str>) -> Result<()> {
    let replace = source.is_none();
    let ext = output_format(path).unwrap_or(if replace { "yaml" } else { "" });
    if !replace {
        let target = match ext {
            "yaml" | "yml" => settings::Target::Yaml,
            "toml" => settings::Target::Toml,
            "json" => settings::Target::Json,
            _ => settings::Target::Other,
        };
        settings::prepare(&mut value, target)?;
    }
    ensure!(value.is_mapping(), "expected a configuration map");
    let data = match ext {
        "yaml" | "yml" if replace => return save(path, DEFAULT_YAML.as_bytes(), None),
        "toml" if replace => return save(path, DEFAULT_TOML.as_bytes(), None),
        "yaml" | "yml" => yaml::write(&value),
        "toml" => toml_output::write(&value),
        "json" => json::write(&value),
        "env" | "dotenv" => return save(path, &dotenv::encode(&value)?, source),
        ext if missing_encoder(ext) => Err(anyhow::anyhow!("no encoder for {ext}")),
        _ => bail!("expected a YAML, TOML, JSON or dotenv output file"),
    };
    match data {
        Ok(text) => save(path, text.as_bytes(), source),
        Err(err) => {
            // Viper creates the destination before encoding. Reproduce the
            // empty file, but never truncate existing data on a failed gen.
            open_output(path, source, false)?;
            Err(err)
        }
    }
}

fn save(path: &str, data: &[u8], source: Option<&str>) -> Result<()> {
    open_output(path, source, source.is_none())?.write_all(data)?;
    Ok(())
}

fn open_output(path: &str, source: Option<&str>, replace: bool) -> Result<fs::File> {
    // Converted files may contain values expanded from the environment.
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = fs::OpenOptions::new();
    if source.is_some_and(is_dotenv) {
        options.mode(0o600);
    }
    options
        .write(true)
        .create_new(!replace)
        .create(replace)
        .truncate(replace)
        .open(path)
        .with_context(|| format!("write {path}"))
}

#[derive(Default)]
pub struct Options {
    pub check: bool,
    pub as_service: bool,
    pub file: String,
    pub dir: String,
    pub workers: usize,
}

pub fn config_path(file: &str) -> &str {
    if file.is_empty() {
        for path in [
            "config.json",
            "config.toml",
            "config.yaml",
            "config.yml",
            // Keep the original lookup order even for extensions
            // listed by Viper without a decoder. A matching file
            // must report an error rather than select a later file.
            "config.properties",
            "config.props",
            "config.prop",
            "config.hcl",
            "config.tfvars",
            "config.dotenv",
            "config.env",
            "config.ini",
        ] {
            if Path::new(path).is_file() {
                return path;
            }
        }
        "config.yaml"
    } else {
        file
    }
}

fn switch(name: &'static str) -> Arg {
    Arg::new(name)
        .long(name)
        .num_args(0..=1)
        .require_equals(true)
        .default_missing_value("true")
        .default_value("false")
        .value_parser(|s: &str| crate::scalar::boolean(s).ok_or("expected a boolean"))
}

// Limit shell templates to the two supported installation names. Never
// copy an arbitrary executable path or argv[0] into generated shell code.
fn program() -> &'static str {
    if std::env::args_os()
        .next()
        .is_some_and(|path| Path::new(&path).file_name().is_some_and(|s| s == "mosdns"))
    {
        "mosdns"
    } else {
        "mosdns-rust"
    }
}

// Keep help, completion and the actual command parser on one definition.
fn commands() -> Command {
    let cmd = |name: &'static str, text: &'static str| Command::new(name).about(text);
    let file = |description: &'static str| {
        Arg::new("config")
            .short('c')
            .long("config")
            .value_name("FILE")
            .value_hint(ValueHint::FilePath)
            .help(description)
    };
    let directory = || {
        Arg::new("dir")
            .short('d')
            .long("dir")
            .value_name("DIR")
            .value_hint(ValueHint::DirPath)
            .help("working dir")
    };
    let mut probe = cmd("probe", "Run some server tests.");
    for (name, about) in [
        (
            "conn-reuse",
            "Check whether this server supports RFC 1035 connection reuse.",
        ),
        (
            "pipeline",
            "Check whether this server supports RFC 7766 query pipelining.",
        ),
        ("idle-timeout", "Probe server's idle timeout."),
    ] {
        probe = probe.subcommand(
            cmd(name, about).arg(
                Arg::new("address")
                    .value_name("tcp://HOST[:PORT] or tls://HOST[:PORT]")
                    .required(true),
            ),
        );
    }
    let mut completion = cmd(
        "completion",
        "Generate the autocompletion script for the specified shell",
    );
    for (shell, about) in [
        ("bash", "Generate the autocompletion script for bash"),
        ("zsh", "Generate the autocompletion script for zsh"),
        ("fish", "Generate the autocompletion script for fish"),
        (
            "powershell",
            "Generate the autocompletion script for powershell",
        ),
    ] {
        completion = completion.subcommand(
            cmd(shell, about)
                .arg(switch("no-descriptions").help("disable completion descriptions")),
        );
    }
    let mut service = cmd("service", "Manage mosdns as a system service.").subcommand(
        cmd("install", "Install mosdns as a system service.")
            .arg(file("config path"))
            .arg(directory()),
    );
    for (name, about) in [
        ("start", "Start mosdns system service."),
        ("stop", "Stop mosdns system service."),
        ("restart", "Restart mosdns system service."),
        ("status", "Status of mosdns system service."),
        ("uninstall", "Uninstall mosdns from system service."),
    ] {
        service = service.subcommand(cmd(name, about));
    }
    Command::new(program())
        .args_override_self(true)
        .subcommand(
            cmd("start", "Start mosdns main program.")
                .arg(file("config file"))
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
                        .help("Worker count"),
                )
                .arg(switch("as-service").hide(true)),
        )
        .subcommand(
            cmd(
                "config",
                "Generate, convert or check a mosdns configuration.",
            )
            .subcommand(
                cmd(
                    "check",
                    "Check a configuration offline without starting mosdns.",
                )
                .arg(file(
                    "configuration file (default: config in current directory)",
                )),
            )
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
                            .help("input config")
                            .required(true)
                            .value_hint(ValueHint::FilePath),
                    )
                    .arg(
                        Arg::new("out")
                            .short('o')
                            .long("out")
                            .help("output config")
                            .required(true)
                            .value_hint(ValueHint::FilePath),
                    ),
            ),
        )
        .subcommand(probe)
        .subcommand(service)
        .subcommand(completion)
        .subcommand(cmd("version", "Print out version info and exit."))
}

fn value<'a>(matches: &'a ArgMatches, key: &str) -> &'a str {
    matches.get_one::<String>(key).map_or("", String::as_str)
}

pub fn parse(args: &[String]) -> Result<Option<Options>> {
    if let Some((request, words)) = args.split_first()
        && matches!(request.as_str(), "__complete" | "__completeNoDesc")
    {
        complete::run(words, request == "__complete")?;
        return Ok(None);
    }
    let mut root = commands();
    root.build();
    let Some((path, flags)) = arguments::parse(&root, args)? else {
        return Ok(None);
    };
    let mut options = Options::default();
    let opts = &flags;
    match path.as_slice() {
        ["start"] => {
            options.file = value(opts, "config").into();
            options.dir = value(opts, "dir").into();
            options.as_service = flags.get_flag("as-service");
            options.workers = flags
                .get_one::<isize>("cpu")
                .copied()
                .unwrap_or_default()
                .max(0) as usize;
            return Ok(Some(options));
        }
        // Like Go's -X main.version, this identifies the build, not the
        // Cargo package. Runtime environment variables must not change it.
        ["version"] => println!("{}", build_version()),
        ["config", "check"] => {
            options.check = true;
            options.file = value(opts, "config").into();
            return Ok(Some(options));
        }
        ["config", "gen"] => write(
            value(opts, "file"),
            serde_yaml_ng::from_str(DEFAULT_YAML)?,
            None,
        )?,
        ["config", "conv"] => {
            let source = value(opts, "in");
            let target = value(opts, "out");
            let ext = output_format(target).context("missing output file extension")?;
            if is_dotenv(source) && matches!(ext, "env" | "dotenv") {
                save(target, &dotenv::transcode(source)?, Some(source))?;
            } else {
                // Keep binary values intact until the encoder lookup. A bad
                // source must still fail before we create the output file.
                let format = if missing_encoder(ext) { "yaml" } else { ext };
                write(target, read_for(source, format)?, Some(source))?;
            }
        }
        ["probe", sub] => crate::probe::run(sub, value(opts, "address"))?,
        ["service", sub] => {
            if *sub == "install" {
                options.file = value(opts, "config").into();
                options.dir = value(opts, "dir").into();
            }
            service::run(sub, options)?;
        }
        ["completion", sub] => {
            let template = match *sub {
                "bash" => include_str!("cli/complete.bash"),
                "fish" => include_str!("cli/complete.fish"),
                "powershell" => include_str!("cli/complete.ps1"),
                "zsh" => include_str!("cli/complete.zsh"),
                _ => bail!("unsupported shell"),
            };
            let request = if opts.get_flag("no-descriptions") {
                "__completeNoDesc"
            } else {
                "__complete"
            };
            let name = root.get_name();
            let script = template
                .replace("@PROGRAM@", name)
                .replace("@IDENT@", &name.replace('-', "_"))
                .replace("@REQUEST@", request);
            std::io::stdout().write_all(script.as_bytes())?;
        }
        _ => bail!("unknown command"),
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::parse;
    #[test]
    fn options_before_commands_and_help_values() {
        let args = |words: &[&str]| words.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let opts = parse(&args(&[
            "-c", "service", "--cpu=3", "start", "-h=0", "extra",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(opts.file, "service");
        assert_eq!(opts.workers, 3);
        for (words, file, dir) in [
            (&["start", "-c=", "-d="][..], "=", "="),
            (&["start", "-hc=", "-hd", "-c=", "-h=0"], "=", "-c="),
            (&["--config=", "start", "--dir="], "", ""),
            (&["start", "-c", "-d=", "--dir", "-c="], "-d=", "-c="),
            (&["start", "--", "-d=", "-c="], "", ""),
        ] {
            let opts = parse(&args(words)).unwrap().unwrap();
            assert_eq!(opts.file, file);
            assert_eq!(opts.dir, dir);
        }
        // Inspect the selected service operation without installing anything.
        let mut root = super::commands();
        root.build();
        let (path, flags) = super::arguments::parse(
            &root,
            &args(&["-d", "config", "service", "-c", "-local.yaml", "install"]),
        )
        .unwrap()
        .unwrap();
        assert_eq!(path, ["service", "install"]);
        assert_eq!(super::value(&flags, "config"), "-local.yaml");
        assert_eq!(super::value(&flags, "dir"), "config");
        let (_, conv) = super::arguments::parse(&root, &args(&["-i=", "config", "conv", "-o="]))
            .unwrap()
            .unwrap();
        assert_eq!(super::value(&conv, "in"), "=");
        assert_eq!(super::value(&conv, "out"), "=");
        for words in [
            &["config", "gen", "--help=0"][..],
            &["config", "conv", "-h=false", "-i", "example.json"],
            &["service", "install", "--help", "-c"],
            &["service", "install", "--bad", "-h"],
        ] {
            assert!(
                super::arguments::parse(&root, &args(words)).is_err(),
                "{words:?}"
            );
        }
    }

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

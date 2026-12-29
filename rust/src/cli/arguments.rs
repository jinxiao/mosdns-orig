//! Cobra locates a command before parsing its local flags. A flag can
//! precede a command name, and its value can itself look like a command.
use super::{Arg, ArgMatches, Command, Result, switch};

pub(super) fn select<'a>(
    root: &'a Command,
    words: &mut Vec<&str>,
) -> Option<(Vec<&'a str>, &'a Command)> {
    let mut path = Vec::new();
    let mut command = root;
    let mut i = 0;
    while i < words.len() && command.has_subcommands() {
        let word = words[i];
        if word == "--" {
            break;
        }
        if word.starts_with('-') || word.is_empty() {
            // No parent in this tree defines a persistent switch. Cobra
            // adds its implicit --help flag only after locating the leaf.
            i += if !word.contains('=')
                && (word.starts_with("--") || word.len() == 2 && word.starts_with('-'))
            {
                2
            } else {
                1
            };
            continue;
        }
        if word == "help" && !path.is_empty() {
            break;
        }
        let Some(child) = command.find_subcommand(word) else {
            // Cobra reports unknown commands only at the root. Once a
            // command group is selected it displays that group's help.
            if path.is_empty() {
                return None;
            }
            break;
        };
        command = child;
        words.remove(i);
        path.push(child.get_name());
        if word == "help" {
            break;
        }
    }
    Some((path, command))
}

pub(super) fn flags(command: &Command) -> Vec<Arg> {
    let mut flags: Vec<_> = command
        .get_arguments()
        .filter(|a| a.get_long().is_some() && a.get_id() != "help")
        .cloned()
        .collect();
    flags.push(switch("help").short('h'));
    flags
}

// Incomplete requests and help still validate every given flag, but do
// not require positional arguments or missing mandatory flags.
pub(super) fn partial(flags: &[Arg]) -> Command {
    Command::new(super::program())
        .no_binary_name(true)
        .disable_help_flag(true)
        .args_override_self(true)
        .args(
            flags
                .iter()
                .cloned()
                .map(|a| a.required(false).allow_hyphen_values(true)),
        )
        .arg(Arg::new("args").num_args(0..))
}

// A shorthand group ends at the first option taking an argument. If
// nothing follows it, the next word belongs to it even when it starts
// with a dash. A boolean with '=' consumes the rest of its word.
fn value_tail<'a>(word: &'a str, flags: &[Arg]) -> Option<&'a str> {
    if let Some(name) = word.strip_prefix("--") {
        let flag = flags.iter().find(|a| a.get_long() == Some(name))?;
        return (!flag.is_require_equals_set()).then_some("");
    }
    let mut chars = word.strip_prefix('-')?.chars();
    while let Some(short) = chars.next() {
        let flag = flags.iter().find(|a| a.get_short() == Some(short))?;
        if !flag.is_require_equals_set() {
            return Some(chars.as_str());
        }
        if chars.as_str().starts_with('=') {
            break;
        }
    }
    None
}

// pflag treats "-c=" as the attached filename "=". In contrast,
// "--config=" selects the empty string. Leave option values (including
// ones that look like switches) and everything after -- untouched.
fn short_values<'a>(words: Vec<&'a str>, flags: &[Arg]) -> Vec<&'a str> {
    if !words
        .iter()
        .any(|word| word.starts_with('-') && word.ends_with('='))
    {
        return words;
    }
    let mut result = Vec::with_capacity(words.len());
    let mut iter = words.into_iter();
    while let Some(word) = iter.next() {
        if word == "--" {
            result.push(word);
            result.extend(iter);
            break;
        }
        match value_tail(word, flags) {
            Some("=") => {
                result.push(&word[..word.len() - 1]);
                result.push("=");
            }
            Some("") => {
                result.push(word);
                result.extend(iter.next());
            }
            _ => result.push(word),
        }
    }
    result
}

pub(super) fn parse<'a>(
    root: &'a Command,
    args: &[String],
) -> Result<Option<(Vec<&'a str>, ArgMatches)>> {
    let mut words = args.iter().map(String::as_str).collect();
    let (path, command) =
        select(root, &mut words).ok_or_else(|| anyhow::anyhow!("unknown command"))?;
    let flags = flags(command);
    let words = short_values(words, &flags);
    let topic = path == ["help"];
    let group = command.has_subcommands();
    if topic
        || group
        || words
            .iter()
            .any(|w| w.starts_with("-h") || w.starts_with("--help"))
    {
        let preview = partial(&flags).try_get_matches_from(&words)?;
        if preview.get_flag("help") {
            super::help::write(std::io::stdout().lock(), &path, command)?;
            return Ok(None);
        }
        if topic {
            let mut names = preview
                .get_many::<String>("args")
                .into_iter()
                .flatten()
                .map(String::as_str)
                .collect();
            if let Some((topic, target)) = select(root, &mut names) {
                super::help::write(std::io::stdout().lock(), &topic, target)?;
            } else {
                // Keep user-supplied arguments out of diagnostic output.
                eprintln!("Unknown help topic");
                super::help::write(std::io::stderr().lock(), &[], root)?;
            }
            return Ok(None);
        }
        if group {
            super::help::write(std::io::stdout().lock(), &path, command)?;
            return Ok(None);
        }
    }
    // Always use the strict parser for execution, even for --help=false.
    let mut parser = Command::new(super::program())
        .bin_name(format!("{} {}", root.get_name(), path.join(" ")))
        .no_binary_name(true)
        .disable_help_flag(true)
        .args_override_self(true)
        .args(flags.into_iter().map(|a| a.allow_hyphen_values(true)))
        .args(command.get_positionals().cloned());
    if path == ["start"] || path == ["version"] {
        parser = parser.arg(Arg::new("args").num_args(0..));
    }
    Ok(Some((path, parser.try_get_matches_from(words)?)))
}

// Only classify failures from the strict parser. Never include filenames,
// option values or other arbitrary user input in these diagnostics.
pub(crate) fn config_diagnostic(args: &[String], err: &anyhow::Error) -> Option<String> {
    if !err.is::<clap::Error>() {
        return None;
    }
    let mut root = super::commands();
    root.build();
    let mut words = args.iter().map(String::as_str).collect();
    let (path, command) = select(&root, &mut words)?;
    let ["config", operation] = path.as_slice() else {
        return None;
    };
    let flags = flags(command);
    let words = short_values(words, &flags);
    let message = match partial(&flags).try_get_matches_from(&words) {
        Ok(parsed) => {
            let count = parsed
                .get_many::<String>("args")
                .map_or(0, |args| args.len());
            match *operation {
                "gen" if count != 1 => format!("accepts 1 arg(s), received {count}"),
                "conv" if count == 0 => {
                    let missing: Vec<_> = ["in", "out"]
                        .into_iter()
                        .filter(|name| !parsed.contains_id(name))
                        .collect();
                    if missing.is_empty() {
                        return None;
                    }
                    format!("required flag(s) \"{}\" not set", missing.join("\", \""))
                }
                _ => return None,
            }
        }
        Err(_) => {
            let (last, previous) = words.split_last()?;
            if value_tail(last, &flags) != Some("") {
                return None;
            }
            partial(&flags).try_get_matches_from(previous).ok()?;
            if last.starts_with("--") {
                format!("flag needs an argument: {last}")
            } else {
                let short = last.chars().last()?;
                format!("flag needs an argument: '{short}' in -{short}")
            }
        }
    };
    let mut out = Vec::new();
    // The check command silences Cobra's own error and usage output.
    if *operation != "check" {
        use std::io::Write;
        writeln!(out, "Error: {message}").ok()?;
        super::help::write_usage(&mut out, &path, command).ok()?;
        writeln!(out).ok()?;
    }
    let now = crate::local_time::zone().to_datetime(jiff::Timestamp::now());
    Some(format!(
        "{}{} [FATAL] {message}",
        String::from_utf8(out).ok()?,
        now.strftime("%Y-%m-%d %H:%M:%S%.3f")
    ))
}

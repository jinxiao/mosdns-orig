//! Cobra's hidden shell protocol. Resolve a prefix against the CLI metadata
//! without dispatching the command, loading configuration or opening files.
use anyhow::{Result, bail};
use clap::{Arg, Command, parser::ValueSource};
use std::io::{self, Write};

pub(super) fn run(words: &[String], descriptions: bool) -> Result<()> {
    let Some((prefix, args)) = words.split_last() else {
        bail!("completion requires a word at the cursor");
    };
    let descriptions = descriptions
        && [
            "MOSDNS_COMPLETION_DESCRIPTIONS",
            "COBRA_COMPLETION_DESCRIPTIONS",
        ]
        .into_iter()
        .find_map(|name| std::env::var(name).ok().filter(|s| !s.is_empty()))
        .and_then(|value| crate::scalar::boolean(&value))
        .unwrap_or(true);
    let mut root = super::commands(true);
    root.build();
    let mut output = io::stdout().lock();
    let no_files = candidates(&root, args, prefix, |name, about| {
        if descriptions && !about.is_empty() {
            writeln!(
                output,
                "{name}\t{}",
                about.lines().next().unwrap_or_default()
            )
        } else {
            writeln!(output, "{name}")
        }
    })?;
    writeln!(output, ":{}", if no_files { 4 } else { 0 })?;
    let directive = if no_files { "NoFileComp" } else { "Default" };
    // Do not echo arguments to diagnostics, even for invalid flags.
    eprintln!("Completion ended with directive: ShellCompDirective{directive}");
    Ok(())
}

fn candidates(
    root: &Command,
    mut args: &[String],
    prefix: &str,
    mut emit: impl FnMut(&str, &str) -> io::Result<()>,
) -> io::Result<bool> {
    let mut command = root;
    let help = args.first().is_some_and(|word| word == "help");
    if help {
        args = &args[1..];
    }
    while !help && let Some((name, rest)) = args.split_first() {
        if name == "help" || name.starts_with('-') {
            break;
        }
        let Some(child) = command.find_subcommand(name) else {
            break;
        };
        command = child;
        args = rest;
    }

    // Parse only the completed words. Missing required flags and positional
    // arguments are normal here. Keep the original value parsers for switches
    // and numbers, including hidden flags which must never be suggested.
    let mut flags: Vec<_> = command
        .get_arguments()
        .filter(|a| !help && a.get_long().is_some() && a.get_id() != "help")
        .cloned()
        .collect();
    let root_level = std::ptr::eq(command, root);
    let shell = flags.iter().any(|a| a.get_id() == "no-descriptions");
    flags.push(super::switch("help").short('h'));
    // Cobra checks for a pending value before parsing the preceding
    // words. For example, in "start -h -c <tab>" help is already set.
    let context = value_context(&flags, args, prefix);
    let args = match context {
        ValueContext::Pending(rest) => rest,
        _ => args,
    };
    let mut parser = Command::new("complete")
        .no_binary_name(true)
        .disable_help_flag(true)
        .args_override_self(true)
        .args(
            flags
                .iter()
                .cloned()
                .map(|a| a.required(false).allow_hyphen_values(true)),
        )
        .arg(Arg::new("args").num_args(0..));
    let Ok(parsed) = parser.try_get_matches_from_mut(args) else {
        return Ok(false);
    };
    let used = |name: &str| parsed.value_source(name) == Some(ValueSource::CommandLine);
    // Like Cobra, distinguish a terminator from "--" consumed by a flag
    // such as --config. Only the former makes another "--" positional.
    let terminated = args.iter().any(|a| a == "--")
        && parser
            .try_get_matches_from_mut(args.iter().map(String::as_str).chain(["--"]))
            .is_ok_and(|trial| {
                trial.get_raw("args").map_or(0, |v| v.len())
                    > parsed.get_raw("args").map_or(0, |v| v.len())
            });
    let flag = prefix.starts_with('-') && !terminated;
    let prefix = match context {
        ValueContext::Unknown if !terminated => return Ok(false),
        // Cobra still calls the custom completion functions for "help"
        // and shell generators after --, using only the value as prefix.
        ValueContext::Inline(value) if terminated && (help || shell) => value,
        ValueContext::Inline(_) | ValueContext::Pending(_) => return Ok(used("help")),
        _ => prefix,
    };
    if used("help") {
        return Ok(true);
    }
    let positional = used("args");
    if positional && !help && root_level {
        return Ok(false);
    }
    if !flag && shell {
        return Ok(true);
    }
    if flag || !help {
        flags.retain(|a| !a.is_hide_set() && !used(a.get_id().as_str()));
        let target = if help {
            "help"
        } else if root_level {
            "mosdns"
        } else {
            command.get_name()
        };
        if emit_flags(flags, prefix, target, flag, &mut emit)? || flag {
            return Ok(flag);
        }
    }
    if help {
        // The arguments of "help" become the command path after parsing
        // its own flags, so "help -- config" also selects config.
        for word in parsed.get_many::<String>("args").into_iter().flatten() {
            if word == "--" {
                break;
            }
            if word.is_empty() || word.starts_with('-') {
                continue;
            }
            let Some(child) = command.find_subcommand(word).filter(|_| word != "help") else {
                if std::ptr::eq(command, root) {
                    return Ok(true);
                }
                break;
            };
            command = child;
        }
    } else if positional {
        return Ok(false);
    }
    let root_level = std::ptr::eq(command, root);
    let mut children: Vec<_> = command
        .get_subcommands()
        .filter(|s| !s.is_hide_set() && (s.get_name() != "help" || root_level))
        .collect();
    children.sort_by_key(|s| s.get_name());
    for child in &children {
        if child.get_name().starts_with(prefix) {
            if child.get_name() == "help" {
                emit("help", "Help about any command")?;
                continue;
            }
            let about = child
                .get_about()
                .map(ToString::to_string)
                .unwrap_or_default();
            emit(child.get_name(), &about)?;
        }
    }
    Ok(help || !children.is_empty())
}

enum ValueContext<'a> {
    None,
    Pending(&'a [String]),
    Inline(&'a str),
    Unknown,
}

fn value_context<'a>(flags: &[Arg], args: &'a [String], prefix: &'a str) -> ValueContext<'a> {
    let (key, context) = if prefix.starts_with('-') {
        let Some((key, value)) = prefix.split_once('=') else {
            return ValueContext::None;
        };
        (key, ValueContext::Inline(value))
    } else {
        let Some((last, rest)) = args.split_last() else {
            return ValueContext::None;
        };
        if !last.starts_with('-') || matches!(last.as_str(), "-" | "--") || last.contains('=') {
            return ValueContext::None;
        }
        (last.as_str(), ValueContext::Pending(rest))
    };
    // For grouped shorthands Cobra considers only the last letter.
    match flags.iter().find(|a| match key.strip_prefix("--") {
        Some(name) => a.get_long() == Some(name),
        None => a.get_short() == key.chars().last(),
    }) {
        None => ValueContext::Unknown,
        Some(a) if a.is_require_equals_set() && matches!(context, ValueContext::Pending(_)) => {
            ValueContext::None
        }
        Some(_) => context,
    }
}

fn emit_flags(
    mut flags: Vec<Arg>,
    prefix: &str,
    target: &str,
    flag: bool,
    emit: &mut impl FnMut(&str, &str) -> io::Result<()>,
) -> io::Result<bool> {
    flags.sort_by(|a, b| a.get_long().cmp(&b.get_long()));
    for required in [true, false] {
        if !flag && !required {
            break;
        }
        let mut found = false;
        for a in flags.iter().filter(|a| a.is_required_set() == required) {
            let long = format!("--{}", a.get_long().unwrap());
            let short = a.get_short().map(|c| format!("-{c}"));
            for name in std::iter::once(long)
                .chain(short)
                .filter(|s| s.starts_with(prefix))
            {
                let about = if a.get_id() == "help" {
                    format!("help for {target}")
                } else {
                    a.get_help().map(ToString::to_string).unwrap_or_default()
                };
                emit(&name, &about)?;
                found = true;
            }
        }
        if found {
            return Ok(true);
        }
    }
    Ok(false)
}

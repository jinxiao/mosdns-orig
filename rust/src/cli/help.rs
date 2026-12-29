//! Render Cobra-style help from the same command tree used for parsing.
use super::{Command, arguments, program};
use std::io::{self, Write};

pub(super) fn children(command: &Command, root: bool) -> Vec<&Command> {
    // Clap mirrors the entire command tree under its automatic help
    // command. Cobra treats help itself as a leaf.
    if command.get_name() == "help" {
        return Vec::new();
    }
    let mut children: Vec<_> = command
        .get_subcommands()
        .filter(|s| !s.is_hide_set() && (root || s.get_name() != "help"))
        .collect();
    children.sort_by_key(|s| s.get_name());
    children
}

pub(super) fn about(cmd: &Command) -> String {
    if cmd.get_name() == "help" {
        return "Help about any command".into();
    }
    cmd.get_about().map(ToString::to_string).unwrap_or_default()
}

fn introduction(cmd: &Command, path: &[&str], bin: &str) -> String {
    match path {
        ["help"] => format!("Use {bin} help [path to command] for full details."),
        ["completion"] => format!(
            "Generate the autocompletion script for {bin} for the specified shell.\nUse {bin} help completion [shell] for setup instructions."
        ),
        ["completion", shell] => {
            let setup = match *shell {
                "bash" => format!(
                    "source <({bin} completion bash)\n\nAdd this command to ~/.bashrc to enable completion in new sessions."
                ),
                "zsh" => format!(
                    "autoload -Uz compinit\ncompinit\nsource <({bin} completion zsh)\n\nAdd the source command to ~/.zshrc after compinit for new sessions."
                ),
                "fish" => format!(
                    "{bin} completion fish | source\n\nFor new sessions, save the script in the Fish completions directory.\nmkdir -p ~/.config/fish/completions\n{bin} completion fish > ~/.config/fish/completions/{bin}.fish"
                ),
                "powershell" => format!(
                    "{bin} completion powershell | Out-String | Invoke-Expression\n\nAdd this command to your PowerShell profile ($PROFILE) for new sessions."
                ),
                _ => return about(cmd),
            };
            format!(
                "{}\n\nRun the following in your current shell.\n\n{setup}",
                about(cmd)
            )
        }
        _ => about(cmd),
    }
}

fn usage(path: &[&str]) -> &'static str {
    match path {
        [] | ["config" | "completion" | "service" | "probe"] => " [command]",
        ["help"] => " [command] [flags]",
        ["start"] => " [-c config_file] [-d working_dir]",
        ["service", "install"] => " [-d working_dir] [-c config_file]",
        ["service", _] | ["completion", "bash"] => "",
        ["config", "gen"] => " config_file",
        ["config", "conv"] => " -i input_cfg -o output_cfg",
        ["probe", _] => " {tcp|tls}://server_addr[:port]",
        _ => " [flags]",
    }
}

pub(super) fn write(mut out: impl Write, path: &[&str], cmd: &Command) -> io::Result<()> {
    let bin = program();
    let intro = introduction(cmd, path, bin);
    if !intro.is_empty() {
        writeln!(out, "{intro}\n")?;
    }
    write_usage(out, path, cmd)
}

pub(super) fn write_usage(mut out: impl Write, path: &[&str], cmd: &Command) -> io::Result<()> {
    let full = std::iter::once(program())
        .chain(path.iter().copied())
        .collect::<Vec<_>>()
        .join(" ");
    writeln!(out, "Usage:\n  {full}{}", usage(path))?;
    let entries = children(cmd, path.is_empty());
    if !entries.is_empty() {
        let width = entries
            .iter()
            .map(|s| s.get_name().len())
            .max()
            .unwrap_or(0)
            .max(11);
        writeln!(out, "\nAvailable Commands:")?;
        for entry in &entries {
            writeln!(out, "  {:width$} {}", entry.get_name(), about(entry))?;
        }
    }
    let mut flags = arguments::flags(cmd);
    flags.retain(|a| !a.is_hide_set());
    flags.sort_by(|a, b| a.get_long().cmp(&b.get_long()));
    let mut rows = Vec::new();
    for arg in flags {
        let Some(name) = arg.get_long() else { continue };
        let short = arg
            .get_short()
            .map_or("    ".to_string(), |c| format!("-{c}, "));
        let kind = if arg.is_require_equals_set() {
            "[=true|false]"
        } else if name == "cpu" {
            " int"
        } else {
            " string"
        };
        let desc = if name == "help" {
            format!("help for {}", cmd.get_name())
        } else {
            arg.get_help().map(ToString::to_string).unwrap_or_default()
        };
        rows.push((format!("  {short}--{name}{kind}"), desc));
    }
    let width = rows.iter().map(|(label, _)| label.len()).max().unwrap_or(0);
    writeln!(out, "\nFlags:")?;
    for (label, desc) in rows {
        writeln!(out, "{label:width$}   {desc}")?;
    }
    if !entries.is_empty() {
        writeln!(
            out,
            "\nUse \"{full} [command] --help\" for more information about a command."
        )?;
    }
    Ok(())
}

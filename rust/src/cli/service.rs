//! Linux service managers. Only install and uninstall modify service files.
mod init;
use super::Options;
use anyhow::{Context, Result, bail, ensure};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    thread::sleep,
    time::Duration,
};

const UNIT: &str = "mosdns.service";
const MARKER: &str = "# Managed by mosdns-rust service install\n";

fn quoted(value: &str) -> Result<String> {
    ensure!(
        !value.chars().any(char::is_control),
        "control character in service argument"
    );
    // No shell. Disable systemd environment expansion with the ':' command
    // prefix, and escape specifiers separately from unit file quoting.
    let mut out = String::from("\"");
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            ';' => out.push_str("\\x3b"),
            _ => out.push(c),
        }
    }
    out.push('"');
    Ok(out)
}

fn working_directory(exe: &Path, opts: &Options) -> Result<PathBuf> {
    Ok(if opts.dir.is_empty() {
        exe.parent().context("executable has no parent")?.to_owned()
    } else {
        std::path::absolute(&opts.dir)?
    })
}

fn render(exe: &Path, opts: &Options) -> Result<String> {
    let dir = working_directory(exe, opts)?;
    let path_arg = |p: &Path| quoted(p.to_str().context("service paths must be UTF-8")?);
    let mut command = format!(
        ":{} start --as-service -d {}",
        path_arg(exe)?,
        path_arg(&dir)?
    );
    if !opts.file.is_empty() {
        command.push(' ');
        command.push_str(&quoted(&format!("--config={}", opts.file))?);
    }
    Ok(format!(
        "{MARKER}[Unit]\nDescription=A DNS forwarder\nStartLimitIntervalSec=5\nStartLimitBurst=10\n\n[Service]\nExecStart={command}\nRestart=always\nRestartSec=120\nEnvironmentFile=-/etc/sysconfig/mosdns\n\n[Install]\nWantedBy=multi-user.target\n"
    ))
}

struct Manager {
    directory: PathBuf,
    ctl: PathBuf,
}

trait Service {
    fn install(&self, exe: &Path, options: &Options) -> Result<()>;
    fn uninstall(&self) -> Result<()>;
    fn action(&self, action: &str) -> Result<()>;
    fn status(&self) -> Result<&'static str>;
}

impl Service for Manager {
    fn action(&self, action: &str) -> Result<()> {
        let mut cmd = Command::new(&self.ctl);
        cmd.arg(action);
        if action != "daemon-reload" {
            cmd.arg(UNIT);
        }
        let status = cmd.status().context("run systemctl")?;
        ensure!(status.success(), "systemctl {action} failed ({status})");
        Ok(())
    }

    fn install(&self, exe: &Path, options: &Options) -> Result<()> {
        let contents = render(exe, options)?;
        let path = self.directory.join(UNIT);
        // Check all unit search paths, including generated units, aliases
        // and vendor files. A local unit must not shadow another service.
        let result = Command::new(&self.ctl)
            .args([
                "show",
                "--all",
                "--property=LoadState,FragmentPath,DropInPaths",
                UNIT,
            ])
            .output()?;
        let info = std::str::from_utf8(&result.stdout)?;
        ensure!(
            result.status.success()
                && ["LoadState=not-found", "FragmentPath=", "DropInPaths="]
                    .iter()
                    .all(|expected| info.lines().any(|line| line == *expected)),
            "mosdns.service already exists or its availability could not be verified"
        );
        // When no main unit exists the manager may not have read any
        // overrides yet. Look for those files along the manager's search path.
        let paths = Command::new(&self.ctl)
            .args(["show", "--property=UnitPath", "--value"])
            .output()?;
        let paths_text = std::str::from_utf8(&paths.stdout)?;
        ensure!(
            paths.status.success() && !paths_text.trim().is_empty(),
            "cannot read systemd unit search path"
        );
        for directory in paths_text.split_ascii_whitespace() {
            ensure!(
                Path::new(directory).is_absolute() && !directory.contains('\\'),
                "invalid systemd unit search path"
            );
            for name in [UNIT, "mosdns.service.d"] {
                let candidate = Path::new(directory).join(name);
                match fs::symlink_metadata(&candidate) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                    Err(e) => return Err(e.into()),
                    Ok(_) => bail!("existing service or overrides at {}", candidate.display()),
                }
            }
        }
        let installed = publish(&path, &contents, 0o644)?;
        if let Err(error) = self
            .action("enable")
            .and_then(|_| self.action("daemon-reload"))
        {
            if let Err(rollback) = self.remove(&installed) {
                bail!("{error:#}. Rollback failed: {rollback:#}");
            }
            return Err(error.context("service installation rolled back"));
        }
        Ok(())
    }

    fn uninstall(&self) -> Result<()> {
        let path = self.directory.join(UNIT);
        let file = owned_file(&path, MARKER)?;
        self.remove(&file)
    }

    fn status(&self) -> Result<&'static str> {
        let result = Command::new(&self.ctl)
            .args(["show", "--property=LoadState,ActiveState", UNIT])
            .output()?;
        ensure!(
            result.status.success(),
            "systemctl show failed ({})",
            result.status
        );
        let fields = std::str::from_utf8(&result.stdout)?;
        ensure!(
            !fields.lines().any(|l| l == "LoadState=not-found"),
            "mosdns is not installed"
        );
        Ok(
            match fields.lines().find_map(|s| s.strip_prefix("ActiveState=")) {
                Some("active" | "activating") => "running",
                Some("inactive") => "stopped",
                Some("failed") => bail!("service in failed state"),
                _ => bail!("unknown service state"),
            },
        )
    }
}

impl Manager {
    fn remove(&self, file: &fs::File) -> Result<()> {
        let path = self.directory.join(UNIT);
        verify(&path, file)?;
        let disabled = self.action("disable");
        verify(&path, file)?;
        if let Err(error) = disabled {
            return Err(error.context("disable failed, leaving the unit in place"));
        }
        fs::remove_file(&path)?;
        self.action("daemon-reload")
    }
}

fn publish(path: &Path, contents: &str, mode: u32) -> Result<fs::File> {
    let mut file =
        tempfile::NamedTempFile::new_in(path.parent().context("missing service directory")?)?;
    file.write_all(contents.as_bytes())?;
    file.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    file.as_file().sync_all()?;
    file.persist_noclobber(path)
        .with_context(|| format!("install {}", path.display()))
}

fn owned_file(path: &Path, marker: &str) -> Result<fs::File> {
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    ensure!(file.metadata()?.is_file(), "expected regular service file");
    let mut header = vec![0; marker.len()];
    file.read_exact(&mut header)
        .context("unrecognized service file")?;
    ensure!(
        header == marker.as_bytes(),
        "refusing to uninstall another service's file"
    );
    Ok(file)
}

fn verify(path: &Path, file: &fs::File) -> Result<()> {
    let original = file.metadata()?;
    let current = fs::symlink_metadata(path)?;
    ensure!(
        current.dev() == original.dev() && current.ino() == original.ino(),
        "service file changed during the operation"
    );
    Ok(())
}

pub(super) fn run(action: &str, options: Options) -> Result<()> {
    ensure!(
        cfg!(target_os = "linux"),
        "service management requires Linux"
    );
    let manager: &dyn Service = if Path::new("/run/systemd/system").is_dir() {
        &Manager {
            directory: "/etc/systemd/system".into(),
            ctl: "/usr/bin/systemctl".into(),
        }
    } else {
        &init::Manager::detect().context("no running systemd, procd or OpenRC service manager")?
    };
    match action {
        "install" => manager.install(&std::env::current_exe()?, &options),
        "uninstall" => manager.uninstall(),
        "start" => {
            manager.action("start")?;
            sleep(Duration::from_secs(1));
            match manager.status() {
                Ok(state) => println!("service is {state}"),
                Err(e) => diagnostic!("cannot get service status: {e}"),
            }
            Ok(())
        }
        "stop" | "restart" => manager.action(action),
        "status" => {
            println!("{}", manager.status()?);
            Ok(())
        }
        _ => bail!("unknown service command"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn mock(root: &Path) -> Manager {
        let manager = Manager {
            directory: root.into(),
            ctl: root.join("systemctl"),
        };
        fs::write(
            &manager.ctl,
            r#"#!/bin/sh
set -eu
cd "$(dirname "$0")"
echo "$*" >> systemctl.log
if [ -f "fail-$1" ]; then
    mv "fail-$1" "failed-$1"
    exit 1
fi
if [ "$1" = show ]; then
    if [ "$2" = --property=UnitPath ]; then
        echo "$PWD $PWD/vendor-units"
        exit 0
    fi
    if [ -f mosdns.service ] || [ -f vendor ]; then
        echo LoadState=loaded
        if [ -f failed ]; then echo ActiveState=failed; else echo ActiveState=active; fi
        echo FragmentPath=/usr/lib/systemd/system/mosdns.service
    else
        echo LoadState=not-found
        echo FragmentPath=
    fi
    if [ -f dropin ]; then echo DropInPaths=/tmp/override.conf; else echo DropInPaths=; fi
fi
"#,
        )
        .unwrap();
        fs::set_permissions(&manager.ctl, fs::Permissions::from_mode(0o700)).unwrap();
        manager
    }

    // Exercise the actual unit parser and installation links without a
    // running manager. Every invocation is rooted in the temporary tree.
    #[test]
    #[ignore = "requires Linux systemctl with offline --root support"]
    fn systemd_offline_unit_links() {
        let root = tempfile::tempdir().unwrap();
        let units = root.path().join("etc/systemd/system");
        fs::create_dir_all(&units).unwrap();
        fs::write(
            units.join("multi-user.target"),
            "[Unit]\nDescription=Test target\n",
        )
        .unwrap();
        let options = Options {
            file: "test 100% $NAME.yaml".into(),
            ..Default::default()
        };
        let contents = render(Path::new("/usr/bin/mosdns-rust"), &options).unwrap();
        fs::write(units.join(UNIT), &contents).unwrap();
        let ctl = |action: &str, ok: bool| {
            let result = Command::new("systemctl")
                .arg("--root")
                .arg(root.path())
                .args([action, UNIT])
                .env_remove("SYSTEMD_UNIT_PATH")
                .env("LC_ALL", "C")
                .output()
                .unwrap();
            assert_eq!(
                result.status.success(),
                ok,
                "{action}: {}",
                String::from_utf8_lossy(&result.stderr)
            );
            String::from_utf8(result.stdout).unwrap()
        };
        let link = units.join("multi-user.target.wants").join(UNIT);
        assert_eq!(ctl("is-enabled", false).trim(), "disabled");
        ctl("enable", true);
        assert_eq!(ctl("is-enabled", true).trim(), "enabled");
        let target = fs::read_link(&link).unwrap();
        if target.is_absolute() {
            assert_eq!(target, Path::new("/etc/systemd/system").join(UNIT));
        } else {
            assert_eq!(
                link.canonicalize().unwrap(),
                units.join(UNIT).canonicalize().unwrap()
            );
        }
        ctl("disable", true);
        assert_eq!(ctl("is-enabled", false).trim(), "disabled");
        assert!(!link.is_symlink());
        assert_eq!(fs::read_to_string(units.join(UNIT)).unwrap(), contents);
    }

    #[test]
    fn temporary_unit_lifecycle() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let manager = mock(root);
        let exe = std::env::current_exe().unwrap();
        let options = Options {
            file: "-config 100% $NAME \"test\".yaml".into(),
            ..Default::default()
        };
        let unit = root.join(UNIT);
        manager.install(&exe, &options).unwrap();
        let contents = fs::read_to_string(&unit).unwrap();
        assert!(contents.contains("Restart=always"));
        assert!(contents.contains(r#""--config=-config 100%% $NAME \"test\".yaml""#));
        let args = [
            "start".into(),
            "--as-service".into(),
            format!("--config={}", options.file),
        ];
        assert_eq!(
            super::super::parse(&args).unwrap().unwrap().file,
            options.file
        );
        assert!(manager.install(&exe, &options).is_err());
        assert_eq!(manager.status().unwrap(), "running");
        fs::write(root.join("failed"), b"").unwrap();
        assert!(manager.status().is_err());
        manager.uninstall().unwrap();
        assert!(!unit.exists());
        let log = fs::read_to_string(root.join("systemctl.log")).unwrap();
        assert_eq!(
            log.lines()
                .filter(|l| !l.starts_with("show "))
                .collect::<Vec<_>>(),
            [
                "enable mosdns.service",
                "daemon-reload",
                "disable mosdns.service",
                "daemon-reload"
            ]
        );
        fs::write(&unit, "# preexisting unrelated unit file\n[Unit]\n").unwrap();
        assert!(manager.uninstall().is_err());
        assert!(unit.exists());
        assert!(quoted("name\n[Service]").is_err());
    }

    #[test]
    fn reject_orphan_dropins_before_writing_unit() {
        let dir = tempfile::tempdir().unwrap();
        let manager = mock(dir.path());
        let overrides = dir.path().join("vendor-units/mosdns.service.d");
        fs::create_dir_all(&overrides).unwrap();
        fs::write(overrides.join("config.conf"), "[Service]\n").unwrap();
        let error = manager
            .install(Path::new("/usr/bin/mosdns-rust"), &Options::default())
            .unwrap_err();
        assert!(error.to_string().contains("mosdns.service.d"));
        assert!(!dir.path().join(UNIT).exists());
        assert!(
            !fs::read_to_string(dir.path().join("systemctl.log"))
                .unwrap()
                .contains("enable ")
        );
    }

    #[test]
    fn failed_install_does_not_shadow_or_leave_a_unit() {
        for failure in [
            "fail-enable",
            "fail-daemon-reload",
            "fail-show",
            "vendor",
            "dropin",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let manager = mock(dir.path());
            fs::write(dir.path().join(failure), b"").unwrap();
            let install =
                || manager.install(Path::new("/usr/bin/mosdns-rust"), &Options::default());
            assert!(install().is_err());
            assert!(!dir.path().join(UNIT).exists());
            if !matches!(failure, "vendor" | "dropin") {
                install().unwrap();
            }
        }
    }
}

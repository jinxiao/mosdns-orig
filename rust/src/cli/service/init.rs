//! OpenWrt procd and OpenRC both use /etc/init.d/mosdns. Publish an
//! executable script and enable it with exclusive, manager-specific links.
use super::{MARKER, Options, Service, owned_file, publish, verify, working_directory};
use anyhow::{Context, Result, bail, ensure};
use std::{
    fs, io,
    os::unix::fs::symlink,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Clone, Copy)]
enum Kind {
    Procd,
    OpenRc,
}

pub(super) struct Manager {
    kind: Kind,
    etc: PathBuf,
}

fn quote(s: &str) -> Result<String> {
    ensure!(
        !s.chars().any(char::is_control),
        "control character in service argument"
    );
    Ok(format!("'{}'", s.replace('\'', "'\\''")))
}

impl Manager {
    pub(super) fn detect() -> Option<Self> {
        let kind = if Path::new("/sbin/procd").is_file()
            && Path::new("/etc/rc.common").is_file()
            && fs::read_to_string("/proc/1/comm").ok()?.trim() == "procd"
        {
            Kind::Procd
        } else if Path::new("/run/openrc/softlevel").is_file()
            && Path::new("/sbin/openrc-run").is_file()
        {
            Kind::OpenRc
        } else {
            return None;
        };
        Some(Self {
            kind,
            etc: "/etc".into(),
        })
    }

    fn header(&self) -> String {
        let interpreter = match self.kind {
            Kind::Procd => "/bin/sh /etc/rc.common",
            Kind::OpenRc => "/sbin/openrc-run",
        };
        format!("#!{interpreter}\n{MARKER}")
    }

    fn script(&self) -> PathBuf {
        self.etc.join("init.d/mosdns")
    }

    fn links(&self) -> Vec<PathBuf> {
        match self.kind {
            // kardianos/service v1.3.0 installs S50/K02 even though its
            // template says 21/89. Match the effective boot order and keep
            // rc.common enable/disable consistent with the installed links.
            Kind::Procd => vec![
                self.etc.join("rc.d/S50mosdns"),
                self.etc.join("rc.d/K02mosdns"),
            ],
            Kind::OpenRc => vec![self.etc.join("runlevels/default/mosdns")],
        }
    }

    fn render(&self, exe: &Path, opts: &Options) -> Result<String> {
        let path = |p: &Path| quote(p.to_str().context("service paths must be UTF-8")?);
        let exe_arg = path(exe)?;
        let mut args = format!(
            "start --as-service -d {}",
            path(&working_directory(exe, opts)?)?
        );
        if !opts.file.is_empty() {
            args.push(' ');
            args.push_str(&quote(&format!("--config={}", opts.file))?);
        }
        let header = self.header();
        // OpenRC evaluates command_args. Keep it constant and let a
        // foreground exec pass the literal arguments to the DNS server.
        Ok(match self.kind {
            Kind::Procd => format!(
                r#"{header}USE_PROCD=1
START=50
STOP=02

start_service() {{
    procd_open_instance
    procd_set_param command {exe_arg} {args}
    procd_set_param respawn 3600 5 5
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_set_param pidfile /var/run/mosdns.pid
    procd_close_instance
}}
"#
            ),
            Kind::OpenRc => format!(
                r#"{header}description='A DNS forwarder'
supervisor=supervise-daemon
command=/bin/sh
command_args='/etc/init.d/mosdns --mosdns-exec'
output_log=/var/log/mosdns.log
error_log=/var/log/mosdns.err

if [ "${{1:-}}" = --mosdns-exec ]; then
    exec {exe_arg} {args}
fi
"#
            ),
        })
    }

    fn command(&self, action: &str) -> Command {
        let mut cmd = match self.kind {
            Kind::Procd => Command::new(self.script()),
            Kind::OpenRc => {
                let mut c = Command::new("/sbin/rc-service");
                c.arg("mosdns");
                c
            }
        };
        cmd.arg(action);
        cmd
    }

    fn preflight(&self) -> Result<()> {
        match self.kind {
            Kind::Procd => {
                for entry in fs::read_dir(self.etc.join("rc.d"))? {
                    let name = entry?.file_name();
                    let bytes = name.as_encoded_bytes();
                    ensure!(
                        !(bytes.len() == 9
                            && matches!(bytes[0], b'S' | b'K')
                            && bytes.ends_with(b"mosdns")),
                        "existing mosdns startup link"
                    );
                }
            }
            Kind::OpenRc => {
                // openrc-run sources conf.d/mosdns.<runlevel> before
                // conf.d/mosdns. Reject even orphaned or dangling overrides.
                for entry in fs::read_dir(self.etc.join("conf.d"))? {
                    let name = entry?.file_name();
                    ensure!(
                        name != "mosdns" && !name.as_encoded_bytes().starts_with(b"mosdns."),
                        "existing mosdns OpenRC configuration"
                    );
                }
                for entry in fs::read_dir(self.etc.join("runlevels"))? {
                    let path = entry?.path();
                    if fs::metadata(&path)?.is_dir() {
                        absent(&path.join("mosdns"))?;
                    }
                }
            }
        }
        Ok(())
    }
}

fn absent(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
        Ok(_) => bail!("existing service file at {}", path.display()),
    }
}

fn ours(link: &Path, script: &Path) -> Result<bool> {
    match fs::read_link(link) {
        Ok(target) if target == script => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
        _ => bail!("unexpected service link at {}", link.display()),
    }
}

impl Service for Manager {
    fn install(&self, exe: &Path, opts: &Options) -> Result<()> {
        self.preflight()?;
        let script = self.script();
        let file = publish(&script, &self.render(exe, opts)?, 0o755)?;
        let links = self.links();
        for (i, link) in links.iter().enumerate() {
            if let Err(error) = symlink(&script, link) {
                verify(&script, &file)?;
                for installed in &links[..i] {
                    if ours(installed, &script)? {
                        fs::remove_file(installed)?;
                    }
                }
                verify(&script, &file)?;
                fs::remove_file(&script)?;
                return Err(error).with_context(|| format!("enable {}", link.display()));
            }
        }
        Ok(())
    }
    fn uninstall(&self) -> Result<()> {
        let script = self.script();
        let file = owned_file(&script, &self.header())?;
        let links = self.links();
        for link in &links {
            ours(link, &script)?;
        }
        for link in links {
            verify(&script, &file)?;
            if ours(&link, &script)? {
                fs::remove_file(link)?;
            }
        }
        verify(&script, &file)?;
        fs::remove_file(script)?;
        Ok(())
    }
    fn action(&self, action: &str) -> Result<()> {
        let status = self.command(action).status()?;
        ensure!(status.success(), "mosdns {action} failed ({status})");
        Ok(())
    }
    fn status(&self) -> Result<&'static str> {
        let output = self.command("status").output()?;
        let text = String::from_utf8_lossy(&output.stdout);
        self.state(output.status.code(), &text)
    }
}

impl Manager {
    fn state(&self, code: Option<i32>, text: &str) -> Result<&'static str> {
        match (self.kind, code) {
            (Kind::OpenRc, Some(0)) => Ok("running"),
            (Kind::OpenRc, Some(3)) => Ok("stopped"),
            (Kind::Procd, Some(0)) if text.starts_with("running") => Ok("running"),
            (Kind::Procd, Some(0 | 3)) if text.starts_with("inactive") => Ok("stopped"),
            _ => bail!("cannot determine mosdns status (exit code {code:?})"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn manager(root: &Path, kind: Kind) -> Manager {
        for d in [
            "init.d",
            "rc.d",
            "conf.d",
            "runlevels/boot",
            "runlevels/default",
        ] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        Manager {
            kind,
            etc: root.into(),
        }
    }

    #[test]
    fn lifecycle_and_literal_arguments() {
        for kind in [Kind::Procd, Kind::OpenRc] {
            let root = tempfile::tempdir().unwrap();
            let root = root.path();
            let manager = manager(root, kind);
            let exe = root.join("mos dns' version");
            let opts = Options {
                dir: root.join("data spaces ' $HOME").to_str().unwrap().into(),
                file: "-config ' \" $HOME * ; $(echo unexpected).yaml".into(),
                ..Default::default()
            };
            manager.install(&exe, &opts).unwrap();
            let script = manager.script();
            let links = manager.links();
            assert_eq!(
                fs::metadata(&script).unwrap().permissions().mode() & 0o777,
                0o755
            );
            for link in &links {
                assert_eq!(fs::read_link(link).unwrap(), script);
            }
            assert!(manager.install(&exe, &opts).is_err());

            // Stub the process manager only. Execute the actual shell code.
            let stub = root.join("supervise-daemon");
            fs::write(&stub, "#!/bin/sh\nprintf '%s\\n' \"$@\"\n").unwrap();
            fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();
            fs::write(&exe, "#!/bin/sh\nprintf '%s\\n' \"$0\" \"$@\"\n").unwrap();
            fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
            let harness = r#"
procd_open_instance() { :; }
procd_close_instance() { :; }
procd_set_param() { if [ "$1" = command ]; then shift; printf '%s\n' "$@"; fi; }
ebegin() { :; }
eend() { return "$1"; }
. "$1"
if [ "${USE_PROCD:-}" = 1 ]; then
    start_service
else
    [ "$supervisor" = supervise-daemon ]
    [ "$command" = /bin/sh ]
    [ "$command_args" = '/etc/init.d/mosdns --mosdns-exec' ]
    if [ -n "${OPENRC_HELPER:-}" ]; then
        set +u
        extra_commands=
        . "$OPENRC_HELPER"
        supervise_start
    fi
    script=$1
    set -- --mosdns-exec
    . "$script"
fi
"#;
            let mut shells = vec![Command::new("/bin/sh")];
            if let Some(path) = std::env::var_os("MOSDNS_TEST_BUSYBOX") {
                let mut ash = Command::new(path);
                ash.arg("ash");
                shells.push(ash);
            }
            let helper = std::env::var_os("MOSDNS_TEST_OPENRC");
            for mut shell in shells {
                shell.env_clear();
                if let Some(value) = &helper {
                    shell.env("OPENRC_HELPER", value);
                }
                let output = shell
                    .current_dir(root)
                    .env("PATH", root)
                    .env("RC_SVCNAME", "mosdns")
                    .args(["-eu", "-c", harness, "test"])
                    .arg(&script)
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "{:?}",
                    String::from_utf8_lossy(&output.stderr)
                );
                let argv = String::from_utf8(output.stdout).unwrap();
                let mut expected = Vec::new();
                if matches!(kind, Kind::OpenRc) && helper.is_some() {
                    expected.extend([
                        "mosdns",
                        "--start",
                        "--stdout",
                        "/var/log/mosdns.log",
                        "--stderr",
                        "/var/log/mosdns.err",
                        "/bin/sh",
                        "--",
                        "/etc/init.d/mosdns",
                        "--mosdns-exec",
                    ]);
                }
                expected.push(exe.to_str().unwrap());
                let config = format!("--config={}", opts.file);
                expected.extend(["start", "--as-service", "-d", &opts.dir, &config]);
                assert_eq!(argv.lines().collect::<Vec<_>>(), expected);
            }
            manager.uninstall().unwrap();
            assert!(!script.exists());
            assert!(links.iter().all(|l| fs::symlink_metadata(l).is_err()));
            assert!(manager.uninstall().is_err());
        }
        assert!(quote("invalid\nline").is_err());
    }

    #[test]
    fn refuse_external_services_and_modified_links() {
        let exe = Path::new("/usr/bin/mosdns");
        for (kind, conflict) in [
            (Kind::Procd, "rc.d/S99mosdns"),
            (Kind::OpenRc, "runlevels/boot/mosdns"),
            (Kind::OpenRc, "conf.d/mosdns"),
            (Kind::OpenRc, "conf.d/mosdns.default"),
            (Kind::OpenRc, "conf.d/mosdns.legacy"),
        ] {
            let root = tempfile::tempdir().unwrap();
            let manager = manager(root.path(), kind);
            symlink("absent", root.path().join(conflict)).unwrap();
            assert!(manager.install(exe, &Options::default()).is_err());
            assert!(!manager.script().exists());
        }
        let root = tempfile::tempdir().unwrap();
        let manager = manager(root.path(), Kind::Procd);
        fs::write(manager.script(), "existing service").unwrap();
        assert!(manager.install(exe, &Options::default()).is_err());
        assert!(manager.uninstall().is_err());
        assert_eq!(
            fs::read_to_string(manager.script()).unwrap(),
            "existing service"
        );
        fs::remove_file(manager.script()).unwrap();
        manager.install(exe, &Options::default()).unwrap();
        let links = manager.links();
        fs::remove_file(&links[1]).unwrap();
        symlink("../init.d/different", &links[1]).unwrap();
        assert!(manager.uninstall().is_err());
        assert_eq!(fs::read_link(&links[0]).unwrap(), manager.script());
        assert!(manager.script().exists());
    }

    #[test]
    fn service_state_and_control_commands() {
        let root = tempfile::tempdir().unwrap();
        let rc = manager(root.path(), Kind::OpenRc);
        assert_eq!(rc.state(Some(0), "").unwrap(), "running");
        assert_eq!(rc.state(Some(3), "").unwrap(), "stopped");
        assert!(rc.state(Some(2), "").is_err());
        assert!(rc.state(Some(32), "").is_err());
        assert_eq!(
            rc.command("restart").get_args().collect::<Vec<_>>(),
            ["mosdns", "restart"]
        );
        let procd = manager(root.path(), Kind::Procd);
        assert_eq!(procd.state(Some(0), "running\n").unwrap(), "running");
        assert_eq!(procd.state(Some(3), "inactive\n").unwrap(), "stopped");
        assert!(procd.state(Some(1), "not installed").is_err());
        assert!(procd.state(None, "running").is_err());
        assert_eq!(procd.command("stop").get_program(), procd.script());
        assert_eq!(
            procd.command("stop").get_args().collect::<Vec<_>>(),
            ["stop"]
        );
    }

    #[test]
    fn rollback_if_runlevel_is_unavailable() {
        let root = tempfile::tempdir().unwrap();
        let manager = manager(root.path(), Kind::OpenRc);
        fs::remove_dir(root.path().join("runlevels/default")).unwrap();
        assert!(
            manager
                .install(Path::new("/usr/bin/mosdns"), &Options::default())
                .is_err()
        );
        assert!(!manager.script().exists());
    }
}

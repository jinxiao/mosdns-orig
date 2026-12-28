"""Run service lifecycle tests with real PID 1 in disposable, offline x86-64 VMs.

Use trusted local builds. No host service operations, disks, KVM or network
adapters. The host creates a temporary initramfs and runs QEMU as its own user.
"""
import argparse
import gzip
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

# OpenWrt 24.10.5 targets/x86/64/sha256sums
KERNEL = "2453476e27bcc5716e84ece27630c3e494e3d45a4d3240d55b7c3d630d3289c8"
ROOTFS = "fb3245bce37575f1fc9cc467909c37c5b12e49bf7993a34cd19893511bccf40e"

# These scripts run only inside the guest.
INIT = """#!/bin/sh
set -e
[ "$$" = 1 ]
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc
grep -qw mosdns_vm_test /proc/cmdline
mount -t sysfs sysfs /sys
mount -t tmpfs tmpfs /dev
mkdir -p /dev/pts /dev/shm
mount -t devpts devpts /dev/pts
mknod /dev/console c 5 1
mknod /dev/ttyS0 c 4 64
mknod /dev/tty c 5 0
mknod /dev/null c 1 3
mknod /dev/zero c 1 5
mknod /dev/kmsg c 1 11
mknod /dev/random c 1 8
mknod /dev/urandom c 1 9
chmod 666 /dev/null /dev/zero /dev/random /dev/urandom
ip link set lo up
if [ -x /sbin/procd ]; then
    mkdir -p /var/run/ubus /var/lock /var/log /tmp/etc
    chown 81:81 /var/run/ubus
    /probe &
    exec /sbin/procd
fi
exec /usr/lib/systemd/systemd --system --unit=probe.service --log-target=console
"""

PROBE = r"""#!/bin/sh
set -e
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
grep -qw mosdns_vm_test /proc/cmdline
exec >/dev/ttyS0 2>&1
trap 'echo "VM exit $?"; reboot -f' EXIT
if [ -x /sbin/procd ]; then
    sleep 1
    ubus -t 10 wait_for service
    manager=procd
    unit=/etc/init.d/mosdns
    enabled=/etc/rc.d/S50mosdns
    disabled=/etc/rc.d/K02mosdns
    pid() { cat /var/run/mosdns.pid; }
    boot() { "$enabled" boot; }
    halt_unit() { "$disabled" shutdown; }
else
    manager=systemd
    unit=/etc/systemd/system/mosdns.service
    enabled=/etc/systemd/system/multi-user.target.wants/mosdns.service
    pid() { systemctl show mosdns.service -p MainPID --value; }
    boot() { systemctl start multi-user.target; }
    halt_unit() { service stop; }
fi
[ "$(cat /proc/1/comm)" = "$manager" ]
echo "PID 1 is $manager"
service() { mosdns-rust service "$@"; }
expect_state() {
    state=$(service status)
    [ "$state" = "$1" ]
}
check_dns() {
    sleep 1
    expect_state running
    current=$(pid)
    [ "$current" -gt 1 ]
    [ "$(readlink /proc/$current/exe)" = /usr/bin/mosdns-rust ]
    response=$(nslookup -type=A test 127.0.0.1)
    echo "$response" | grep -Fx 'Address: 192.0.2.42'
    echo "DNS OK pid=$current"
}
stopped() {
    sleep 1
    expect_state stopped
    [ ! -e "/proc/$current" ]
    if grep -q '0100007F:0035 ' /proc/net/udp; then exit 1; else [ "$?" = 1 ]; fi
    echo "stopped pid=$current"
}
mkdir -p '/srv/DNS tests'
cat >'/srv/DNS tests/dns file.yaml' <<'CONFIG'
plugins:
  - tag: main
    type: sequence
    args:
      - exec: black_hole 192.0.2.42
  - type: udp_server
    args: {entry: main, listen: "127.0.0.1:53"}
CONFIG
service install -d '/srv/DNS tests' -c 'dns file.yaml'
[ -f "$unit" ]
[ -L "$enabled" ]
[ "$(readlink -f "$enabled")" = "$unit" ]
if [ "$manager" = procd ]; then
    [ -L "$disabled" ]
    [ "$(readlink -f "$disabled")" = "$unit" ]
fi
expect_state stopped
service start
check_dns
old=$current
service restart
check_dns
[ "$old" != "$current" ]
[ ! -e "/proc/$old" ]
service stop
stopped
boot
check_dns
halt_unit
stopped
service uninstall
absent() { [ ! -e "$1" ]; [ ! -L "$1" ]; }
absent "$unit"
absent "$enabled"
if [ "$manager" = procd ]; then absent "$disabled"; fi
echo "PASS $manager"
"""


def verify(path, expected):
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
            raise ValueError(f"expected official OpenWrt 24.10.5 file: {path}")


def write(path, content, mode=0o644):
    path.write_text(content)
    path.chmod(mode)


def procd(root, rootfs):
    verify(rootfs, ROOTFS)
    # Keep rc.common and the original ubus and procd binaries. Only
    # MosDNS should be started, so omit the distribution's startup links.
    subprocess.run(["tar", "--no-same-owner", "--same-permissions", "--exclude=./etc/rc.d/*",
                    "-xzf", rootfs, "-C", root], check=True)
    write(root / "etc/inittab", "::sysinit:/etc/init.d/rcS S boot\n")


def systemd(root, busybox, binary):
    for name in ("dev", "sys", "proc", "etc/systemd/system", "tmp", "var/log", "var/lib",
                 "run", "usr/bin", "usr/lib/systemd", "usr/lib64", "root"):
        (root / name).mkdir(parents=True, exist_ok=True)
    for dest, link in [("bin", "usr/bin"), ("sbin", "usr/bin"), ("lib", "usr/lib"),
                       ("lib64", "usr/lib64"), ("var/run", "../run")]:
        (root / dest).symlink_to(link)
    shutil.copy2(busybox, root / "bin/busybox")
    for name in "sh ip mount sleep mkdir cat grep mknod chmod chown reboot nslookup readlink".split():
        (root / "bin" / name).symlink_to("busybox")
    for name in ("lib/systemd/systemd", "lib/systemd/systemd-executor", "bin/systemctl"):
        shutil.copy2(Path("/usr") / name, root / "usr" / name)
    for exe in ("lib/systemd/systemd", "lib/systemd/systemd-executor", "bin/systemctl", binary):
        path = Path("/usr") / exe
        deps = subprocess.check_output(["ldd", path], text=True)
        if "not found" in deps:
            raise RuntimeError(deps)
        for library in re.findall(r"(/[^\s]+) \(0x", deps):
            dest = root / library.lstrip("/")
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(library, dest)
    write(root / "etc/passwd", "root:x:0:0:root:/root:/bin/sh\n")
    write(root / "etc/group", "root:x:0:\n")
    write(root / "etc/os-release", "ID=debian\n")
    (root / "etc/machine-id").touch()
    units = root / "etc/systemd/system"
    for name in ("multi-user", "basic", "sysinit", "shutdown", "local-fs", "sockets",
                 "timers", "swap", "paths", "slices"):
        write(units / f"{name}.target", "[Unit]\nDescription=VM test\nDefaultDependencies=no\n")
    write(units / "probe.service", """[Unit]
Description=MosDNS check
DefaultDependencies=no
[Service]
Type=oneshot
ExecStart=/probe
StandardOutput=tty
StandardError=tty
TTYPath=/dev/ttyS0
""")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manager", choices=["procd", "systemd"])
    parser.add_argument("kernel", type=Path)
    parser.add_argument("source", type=Path, help="OpenWrt rootfs.tar.gz or Debian busybox-static")
    parser.add_argument("binary", type=Path, help="Rust musl build for procd, GNU for systemd")
    args = parser.parse_args()
    verify(args.kernel, KERNEL)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "root"
        root.mkdir()
        if args.manager == "procd":
            procd(root, args.source)
        else:
            systemd(root, args.source, args.binary.resolve())
        root.chmod(0o755)
        shutil.copy2(args.binary, root / "usr/bin/mosdns-rust")
        write(root / "init", INIT, 0o755)
        write(root / "probe", PROBE, 0o755)
        image = Path(tmp) / "initrd.gz"
        files = subprocess.check_output(["find", ".", "-print0"], cwd=root)
        archive = subprocess.check_output(["cpio", "-0", "-o", "-H", "newc", "--owner=0:0",
                                           "--quiet"], input=files, cwd=root)
        image.write_bytes(gzip.compress(archive, compresslevel=1))
        command = ["qemu-system-x86_64", "-accel", "tcg", "-cpu", "max", "-nodefaults",
                   "-no-user-config", "-m", "384", "-smp", "1", "-display", "none",
                   "-monitor", "none", "-serial", "stdio", "-nic", "none", "-no-reboot",
                   "-kernel", args.kernel, "-initrd", image, "-append",
                   "console=ttyS0 rdinit=/init panic=1 loglevel=4 mosdns_vm_test"]
        result = subprocess.run(command, capture_output=True, timeout=75, stdin=subprocess.DEVNULL)
        output = result.stdout.decode(errors="replace")
        print(output)
        if result.stderr:
            print(result.stderr.decode(errors="replace"))
        result.check_returncode()
        if f"PASS {args.manager}" not in output.splitlines():
            raise SystemExit("service lifecycle did not complete")


if __name__ == "__main__":
    main()

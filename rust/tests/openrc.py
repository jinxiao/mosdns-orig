"""Run a real OpenRC service in a fresh root, with only loopback available.

Pass an extracted, trusted Debian amd64 OpenRC/BusyBox tree and a Rust
executable. No package installation, host service commands or external DNS.
"""
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile

ENV = dict(PATH="/sbin:/usr/sbin:/bin:/usr/bin", HOME="/root", LC_ALL="C")
ADDRESS = ("127.0.0.1", 5353)
TOOLS = ("openrc-run", "rc-service", "rc-update", "supervise-daemon", "openrc")


def prepare(root, source, binary):
    for path in ("bin", "sbin", "lib", "lib64", "usr/bin", "usr/lib", "root", "run/openrc",
                 "var/log", "etc/init.d", "etc/conf.d", "etc/insserv.conf.d", "etc/runlevels/default",
                 "tmp", "dev", "srv/DNS tests"):
        (root / path).mkdir(parents=True, exist_ok=True)
    (root / "var/run").symlink_to("../run")
    (root / "usr/sbin").symlink_to("../sbin")
    (root / "usr/lib/rc").symlink_to("../../lib/rc")
    (root / "dev/null").touch()
    (root / "etc/insserv.conf").touch()
    (root / "etc/passwd").write_text("root:x:0:0:root:/root:/bin/sh\n")
    (root / "etc/group").write_text("root:x:0:\n")
    (root / "etc/rc.conf").write_text('rc_sys="prefix"\nrc_color="NO"\n')
    (root / "run/openrc/softlevel").write_text("default\n")
    (root / "srv/DNS tests/dns file.yaml").write_text("""plugins:
  - tag: main
    type: sequence
    args:
      - exec: black_hole 192.0.2.42
  - type: udp_server
    args:
      entry: main
      listen: 127.0.0.1:5353
""")
    shutil.copytree(source / "usr/lib/rc", root / "lib/rc", symlinks=True)
    tools = [source / "usr/sbin" / name for name in TOOLS]
    for tool in tools:
        shutil.copy2(tool, root / "sbin" / tool.name)
    busy = source / "usr/bin/busybox"
    shutil.copy2(busy, root / "bin/busybox")
    for name in subprocess.check_output([busy, "--list"], env=ENV, text=True).split():
        if name != "busybox" and "/" not in name:
            (root / "bin" / name).symlink_to("busybox")
    shutil.copy2(binary, root / "bin/mosdns-rust")
    for exe in [busy, binary, *tools, source / "usr/lib/rc/bin/rc-depend"]:
        deps = subprocess.run(["ldd", exe], text=True, capture_output=True,
                              env=dict(ENV, LD_LIBRARY_PATH=str(source / "usr/lib/x86_64-linux-gnu")))
        if "not found" in deps.stdout:
            raise RuntimeError(deps.stdout)
        for path in re.findall(r"(/[^\s]+) \(0x", deps.stdout):
            dest = root / ("lib64" if path.startswith("/lib64/") else "lib") / Path(path).name
            if not dest.exists():
                shutil.copyfile(path, dest)
                dest.chmod(0o755)


def query():
    question = b"\x04test\0" + struct.pack("!HH", 1, 1)
    request = struct.pack("!6H", 42, 0x0100, 1, 0, 0, 0) + question
    reply = struct.pack("!6H", 42, 0x8180, 1, 1, 0, 0) + question
    record = struct.pack("!HHIH", 1, 1, 300, 4) + socket.inet_aton("192.0.2.42")
    with socket.socket(type=socket.SOCK_DGRAM) as client:
        client.connect(ADDRESS)
        client.settimeout(.1)
        for _ in range(20):
            client.send(request)
            try:
                answer = client.recv(4096)
            except (socket.timeout, ConnectionRefusedError):
                continue
            assert answer in (reply + b"\xc0\x0c" + record, reply + b"\x04test\0" + record), answer
            print("DNS OK", flush=True)
            return
        raise RuntimeError("No DNS response")


def exercise(root):
    def call(*args):
        print(*args, flush=True)
        return subprocess.check_output(["chroot", root, *args], env=ENV, text=True, timeout=12).strip()

    def service(action, *args):
        result = call("/bin/mosdns-rust", "service", action, *args)
        if result:
            print(result, flush=True)
        return result

    def running():
        assert service("status") == "running"
        query()
        pids = []
        for exe in (root / "proc").glob("[0-9]*/exe"):
            try:
                if exe.samefile(root / "bin/mosdns-rust"):
                    pids.append(exe.parent.name)
            except FileNotFoundError:
                pass
        assert len(pids) == 1, pids
        return pids[0]

    link = root / "etc/runlevels/default/mosdns"
    service("install", "-d", "/srv/DNS tests", "-c", "dns file.yaml")
    assert link.readlink() == Path("/etc/init.d/mosdns")
    call("/sbin/rc-update", "-u")
    assert service("status") == "stopped"
    service("start")
    first = running()
    service("restart")
    assert first != running()
    service("stop")
    assert service("status") == "stopped"
    with socket.socket(type=socket.SOCK_DGRAM) as client:
        client.bind(ADDRESS)
    service("uninstall")
    assert not (root / "etc/init.d/mosdns").exists() and not link.is_symlink()


def isolated(root, source, binary):
    # Refuse to touch networking or start anything without the namespaces
    # and the empty private root created by the parent.
    if (os.getpid() != 1 or os.getuid() != 0 or Path("/proc/self/uid_map").read_text().split()[2:] != ["1"]
            or socket.if_nameindex() != [(1, "lo")] or list(root.iterdir()) != [root / "proc"]
            or (root / "proc/self").readlink() != Path("1")):
        raise SystemExit("Missing namespace isolation")
    # PID 1 must reap orphaned supervisors while rc-service waits for exit.
    child = os.fork()
    if child:
        while True:
            pid, status = os.wait()
            if pid == child:
                sys.exit(os.waitstatus_to_exitcode(status))
    subprocess.run(["ip", "link", "set", "lo", "up"], env=ENV, check=True)
    prepare(root, source, binary)
    try:
        exercise(root)
    finally:
        for log in (root / "var/log").glob("mosdns.*"):
            print(log.name, log.read_text()[-600:])


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Test assertions must be enabled")
    if len(sys.argv) == 3:
        with tempfile.TemporaryDirectory() as tmp:
            proc = Path(tmp) / "proc"
            proc.mkdir()
            subprocess.run(["unshare", "--user", "--map-root-user", "--pid", "--fork", "--kill-child",
                            "--net", "--mount-proc=" + str(proc), sys.executable, "-I", __file__,
                            *sys.argv[1:], tmp], env=ENV, check=True, timeout=45)
    elif len(sys.argv) == 4:
        isolated(Path(sys.argv[3]), Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
    else:
        raise SystemExit("usage: python3 tests/openrc.py DEBIAN_TREE MOSDNS_RUST")

"""Isolated Linux rootless-netns integration test for nftset duplicate handling,
timeout refresh, non-timeout compatibility, concurrent dual-stack writes, and
real error (missing set) SERVFAIL behavior.

Run inside a fresh user+network namespace so host netfilter state is untouched:
    unshare -Urn python3 rust/tests/netfilter_refresh.py rust/target/release/mosdns-rust
"""
import concurrent.futures
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def require_isolated_netns():
    if os.geteuid() != 0:
        raise SystemExit(
            "Run inside an isolated namespace: unshare -Urn python3 rust/tests/netfilter_refresh.py <mosdns-rust>"
        )
    ifaces = {name for _, name in socket.if_nameindex()}
    if "lo" not in ifaces or len(ifaces) > 2:
        raise SystemExit(f"Refusing to run outside an isolated netns (interfaces={sorted(ifaces)})")


def nft(*args, check=True):
    return subprocess.run(
        ["nft", *args],
        check=check,
        text=True,
        capture_output=True,
    )


def query_udp(addr, name, qtype):
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.strip(".").split(".")) + b"\0"
    pkt = struct.pack("!6H", 0x1234, 0x0100, 1, 0, 0, 0) + labels + struct.pack("!2H", qtype, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        s.sendto(pkt, addr)
        resp = s.recv(4096)
    return resp[3] & 0x0F


def run_server(binary, steps, callback):
    with socket.socket(type=socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        addr = probe.getsockname()
    config = {
        "log": {"level": "warn"},
        "plugins": [
            {"tag": "main", "type": "sequence", "args": [{"exec": s} for s in steps]},
            {
                "tag": "udp",
                "type": "udp_server",
                "args": {"entry": "main", "listen": f"127.0.0.1:{addr[1]}"},
            },
        ],
    }
    with tempfile.TemporaryDirectory() as folder:
        cfg = Path(folder) / "config.json"
        cfg.write_text(json.dumps(config))
        env = dict(os.environ, MOSDNS_WORKERS="1")
        env.pop("MOSDNS_GO", None)
        with tempfile.TemporaryFile() as log:
            proc = subprocess.Popen(
                [binary, "start", "-c", str(cfg)],
                stdout=log,
                stderr=subprocess.STDOUT,
                env=env,
            )
            try:
                deadline = time.monotonic() + 5
                while True:
                    out = os.pread(log.fileno(), 65536, 0)
                    assert proc.poll() is None, out.decode(errors="replace")
                    assert time.monotonic() < deadline, out.decode(errors="replace")
                    if b"mosdns-rust native" in out:
                        break
                    time.sleep(0.01)
                callback(addr)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()


def parse_expires_ms(table_dump, elem_pattern):
    m = re.search(elem_pattern + r"[^\n,}]*expires\s+([0-9a-z]+)", table_dump)
    assert m, f"missing expires for {elem_pattern!r} in:\n{table_dump}"
    text = m.group(1)
    total_ms = 0
    for val, unit in re.findall(r"(\d+)(ms|s|m|h)", text):
        v = int(val)
        if unit == "ms":
            total_ms += v
        elif unit == "s":
            total_ms += v * 1000
        elif unit == "m":
            total_ms += v * 60_000
        elif unit == "h":
            total_ms += v * 3_600_000
    return total_ms


def main():
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} <mosdns-rust binary>")
    binary = str(Path(sys.argv[1]).resolve())
    require_isolated_netns()

    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    nft("add", "table", "inet", "dns")
    # 1. Host sets with and without timeout (dual-stack)
    nft("add", "set", "inet", "dns", "host4_plain", "{ type ipv4_addr; }")
    nft("add", "set", "inet", "dns", "host6_plain", "{ type ipv6_addr; }")
    nft("add", "set", "inet", "dns", "host4_ttl", "{ type ipv4_addr; timeout 10s; }")
    nft("add", "set", "inet", "dns", "host6_ttl", "{ type ipv6_addr; timeout 10s; }")
    # 2. Interval sets with and without timeout (dual-stack)
    nft("add", "set", "inet", "dns", "net4_plain", "{ type ipv4_addr; flags interval; }")
    nft("add", "set", "inet", "dns", "net6_plain", "{ type ipv6_addr; flags interval; }")
    nft("add", "set", "inet", "dns", "net4_ttl", "{ type ipv4_addr; flags interval; timeout 10s; }")
    nft("add", "set", "inet", "dns", "net6_ttl", "{ type ipv6_addr; flags interval; timeout 10s; }")

    # Test 1: Refresh + explicit timeout works on timeout sets AND degrades cleanly
    # on non-timeout sets; duplicate writes and concurrent dual-stack writes succeed.
    steps_refresh = [
        "black_hole 192.0.2.44 192.0.2.45 2001:db8:1::44 2001:db8:1::45",
        "nftset inet,dns,host4_plain,ipv4_addr,32,timeout=20 inet,dns,host6_plain,ipv6_addr,128,refresh",
        "nftset inet,dns,net4_plain,ipv4_addr,24,timeout=20 inet,dns,net6_plain,ipv6_addr,64,refresh",
        "nftset inet,dns,host4_ttl,ipv4_addr,32,timeout=20 inet,dns,host6_ttl,ipv6_addr,128,refresh",
        "nftset inet,dns,net4_ttl,ipv4_addr,24,timeout=20 inet,dns,net6_ttl,ipv6_addr,64,refresh",
    ]

    def run_refresh_scenario(dest):
        # Initial dual-stack write
        assert query_udp(dest, "one.test", 1) == 0
        assert query_udp(dest, "one.test", 28) == 0

        # Wait ~2.2s so expires visibly decreases
        time.sleep(2.2)
        before_h4 = parse_expires_ms(
            nft("list", "set", "inet", "dns", "host4_ttl").stdout, r"192\.0\.2\.44"
        )
        before_h6 = parse_expires_ms(
            nft("list", "set", "inet", "dns", "host6_ttl").stdout, r"2001:db8:1::44"
        )
        before_n4 = parse_expires_ms(
            nft("list", "set", "inet", "dns", "net4_ttl").stdout, r"192\.0\.2\.0/24"
        )
        before_n6 = parse_expires_ms(
            nft("list", "set", "inet", "dns", "net6_ttl").stdout, r"2001:db8:1::/64"
        )
        assert before_h4 < 19_000, f"expected host4_ttl < 19s, got {before_h4}ms"
        assert before_h6 < 9_000, f"expected host6_ttl < 9s, got {before_h6}ms"
        assert before_n4 < 19_000, f"expected net4_ttl < 19s, got {before_n4}ms"
        assert before_n6 < 9_000, f"expected net6_ttl < 9s, got {before_n6}ms"

        # Concurrent dual-stack duplicate queries must all succeed and refresh timeouts!
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            futs = [
                pool.submit(query_udp, dest, f"dup{i}.test", 1 if i % 2 == 0 else 28)
                for i in range(16)
            ]
            for f in futs:
                assert f.result() == 0

        after_h4 = parse_expires_ms(
            nft("list", "set", "inet", "dns", "host4_ttl").stdout, r"192\.0\.2\.44"
        )
        after_h6 = parse_expires_ms(
            nft("list", "set", "inet", "dns", "host6_ttl").stdout, r"2001:db8:1::44"
        )
        after_n4 = parse_expires_ms(
            nft("list", "set", "inet", "dns", "net4_ttl").stdout, r"192\.0\.2\.0/24"
        )
        after_n6 = parse_expires_ms(
            nft("list", "set", "inet", "dns", "net6_ttl").stdout, r"2001:db8:1::/64"
        )
        assert after_h4 > before_h4, (before_h4, after_h4)
        assert after_h6 > before_h6, (before_h6, after_h6)
        assert after_n4 > before_n4, (before_n4, after_n4)
        assert after_n6 > before_n6, (before_n6, after_n6)

        # Verify non-timeout sets also received the elements cleanly
        assert "192.0.2.44" in nft("list", "set", "inet", "dns", "host4_plain").stdout
        assert "2001:db8:1::44" in nft("list", "set", "inet", "dns", "host6_plain").stdout
        assert "192.0.2.0/24" in nft("list", "set", "inet", "dns", "net4_plain").stdout
        assert "2001:db8:1::/64" in nft("list", "set", "inet", "dns", "net6_plain").stdout

    run_server(binary, steps_refresh, run_refresh_scenario)

    # Test 2: Default (no_refresh) on interval set with already-existing element
    # treats -EEXIST as success (NOERROR) instead of SERVFAIL.
    steps_no_refresh = [
        "black_hole 192.0.2.44 2001:db8:1::44",
        "nftset inet,dns,net4_plain,ipv4_addr,24 inet,dns,net6_plain,ipv6_addr,64",
    ]

    def run_no_refresh(dest):
        for _ in range(2):
            assert query_udp(dest, "dup.test", 1) == 0
            assert query_udp(dest, "dup.test", 28) == 0

    run_server(binary, steps_no_refresh, run_no_refresh)

    # Test 3: Real kernel failure (missing set -> -ENOENT) still returns SERVFAIL (rcode 2).
    steps_missing = [
        "black_hole 192.0.2.99",
        "nftset inet,dns,does_not_exist,ipv4_addr,24,refresh",
    ]
    run_server(binary, steps_missing, lambda dest: assert_servfail(dest))

    print(
        "PASS: netfilter_refresh (host/interval, timeout/non-timeout, refresh, concurrent dual-stack, -EEXIST vs -ENOENT)"
    )


def assert_servfail(dest):
    rcode = query_udp(dest, "err.test", 1)
    assert rcode == 2, f"expected SERVFAIL (2), got {rcode}"


if __name__ == "__main__":
    main()

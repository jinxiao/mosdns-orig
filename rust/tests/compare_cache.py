"""Measure Linux RSS and query rate while filling two Rust caches over loopback."""
import argparse
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import socket
import statistics
import struct
import subprocess
import tempfile
import time

from compare_udp import pin, wait_ready

CONFIG = """
log: {level: info}
api: {http: "127.0.0.1:API", status: false}
plugins:
  - {type: cache, tag: c, args: {size: 131072}}
  - type: sequence
    tag: resolve
    args:
      - {exec: $c}
      - {matches: has_resp, exec: accept}
      - {exec: black_hole 192.0.2.1}
  - type: udp_server
    args: {entry: resolve, listen: "127.0.0.1:PORT"}
"""
COUNT = 65536
BATCH = 32
ANSWER = struct.pack("!HHHIH4B", 0xc00c, 1, 1, 300, 4, 192, 0, 2, 1)


def stats(pid):
    root = Path(f"/proc/{pid}")
    rss = int((root / "status").read_text().split("VmRSS:")[1].split()[0])
    fields = (root / "stat").read_text().rsplit(")", 1)[1].split()
    return rss, sum(map(int, fields[11:13]))


def fill(client, packets):
    for i in range(0, COUNT, BATCH):
        for packet in packets[i:i+BATCH]:
            client.send(packet)
        ids = set()
        for _ in range(BATCH):
            reply = client.recv(4096)
            j = int.from_bytes(reply[:2], "big")
            if len(reply) != 44 or j not in range(i, i+BATCH) or j in ids:
                raise ValueError("short, duplicate or unexpected reply")
            ids.add(j)
            if (reply[2:12] != b"\x81\x80\0\x01\0\x01\0\0\0\0"
                    or reply[12:28] != packets[j][12:]
                    or reply[28:] != ANSWER):
                raise ValueError("incorrect answer")


def verify(port):
    conn = HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        conn.request("GET", "/metrics")
        response = conn.getresponse()
        if response.status != 200:
            raise RuntimeError(f"metrics HTTP {response.status}")
        metrics = {line.split("{")[0]: float(line.rsplit(" ", 1)[1])
                   for line in response.read().decode().splitlines()
                   if line.startswith("mosdns_cache_") and 'tag="c"' in line}
        if (metrics["mosdns_cache_query_total"] != COUNT or metrics["mosdns_cache_hit_total"] != 0
                or metrics["mosdns_cache_size_current"] != COUNT):
            raise RuntimeError(f"incomplete cache fill: {metrics}")
        return int(metrics["mosdns_cache_size_current"])
    finally:
        conn.close()


def trial(binary, cpu, packets):
    with socket.socket(type=socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        addr = probe.getsockname()
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        api = probe.getsockname()[1]
    with tempfile.NamedTemporaryFile(suffix=".yaml") as cfg, tempfile.TemporaryFile() as log, \
            socket.socket(type=socket.SOCK_DGRAM) as client:
        cfg.write(CONFIG.replace("PORT", str(addr[1])).replace("API", str(api)).encode())
        cfg.flush()
        client.settimeout(2)
        client.connect(addr)
        env = {k: v for k, v in os.environ.items() if not k.startswith("MOSDNS_")}
        command = pin([cpu]) + [binary, "start", "--cpu", "1", "-c", cfg.name]
        with subprocess.Popen(command, env=env, stdout=log, stderr=subprocess.STDOUT) as proc:
            try:
                wait_ready(proc, b"native UDP", log)
                rss0, cpu0 = stats(proc.pid)
                start = time.monotonic()
                fill(client, packets)
                elapsed = time.monotonic() - start
                rss, ticks = stats(proc.pid)
                return dict(queries=COUNT, entries=verify(api), elapsed_s=elapsed,
                            rss_kib=rss, added_kib=rss-rss0,
                            cpu_s=(ticks-cpu0)/os.sysconf("SC_CLK_TCK"), qps=int(COUNT/elapsed))
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before")
    parser.add_argument("after")
    parser.add_argument("--rounds", type=int, default=8)
    args = parser.parse_args()
    cores = sorted(os.sched_getaffinity(0))
    if len(cores) < 2 or args.rounds < 1:
        parser.error("requires two available logical CPUs and at least one round")
    os.sched_setaffinity(0, {cores[-1]})
    packets = [i.to_bytes(2, "big") + b"\x01\0\0\x01\0\0\0\0\0\0\x05"
               + f"{i:05}".encode() + b"\x04test\0\0\x01\0\x01" for i in range(COUNT)]
    rows = {"before": [], "after": []}
    for i in range(args.rounds):
        for engine in (reversed(rows) if i % 2 else rows):
            result = trial(getattr(args, engine), cores[0], packets)
            print(json.dumps(dict(engine=engine, trial=i+1, **result)), flush=True)
            rows[engine].append(result)
    medians = {key: {metric: statistics.median(r[metric] for r in group) for metric in group[0]}
               for key, group in rows.items()}
    print(json.dumps({"medians": medians}))


if __name__ == "__main__":
    main()

"""Compare offline GeoSite and GeoIP validation on identical generated data."""
import argparse
import json
import os
from pathlib import Path
import statistics
import subprocess
import tempfile
import time


def field(tag, data):
    size = len(data)
    head = bytearray([tag * 8 + 2])
    while size >= 128:
        head.append(128 | (size & 127))
        size >>= 7
    head.append(size)
    return head + data


def fixture(root, kind, count):
    data = field(1, b"test")
    for i in range(count):
        if kind == "geosite":
            rule = b"\x08\x02" + field(2, f"host{i}.test".encode())
        else:
            rule = field(1, (0x0A000000 + i).to_bytes(4, "big")) + b"\x10\x20"
        data.extend(field(2, rule))
    path = root / f"{kind}.dat"
    path.write_bytes(field(1, data))
    plugin = "domain_set" if kind == "geosite" else "ip_set"
    args = {kind: [dict(file=str(path), tags=["test"])]}
    cfg = root / f"{kind}.yaml"
    cfg.write_text(json.dumps(dict(plugins=[dict(type=plugin, tag="g", args=args)])))
    return cfg


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline")
    parser.add_argument("rust")
    parser.add_argument("--count", type=int, default=250_000)
    parser.add_argument("--rounds", type=int, default=9)
    args = parser.parse_args()
    if not 1 <= args.count <= 1_000_000 or args.rounds < 1:
        parser.error("requires 1 to 1000000 records and at least one round")
    env = {k: v for k, v in os.environ.items() if not k.startswith("MOSDNS_")}
    with tempfile.TemporaryDirectory() as folder:
        for kind in ("geosite", "geoip"):
            cfg = fixture(Path(folder), kind, args.count)
            samples = {"before": [], "after": []}
            programs = [("before", args.baseline), ("after", args.rust)]
            for index in range(args.rounds + 1):
                for label, binary in programs:
                    start = time.perf_counter_ns()
                    # Reading a pipe wakes communicate on EOF. With only
                    # DEVNULL, a timeout can make wait poll in 50 ms steps.
                    subprocess.run([binary, "config", "check", "-c", cfg], check=True,
                                   env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
                    elapsed = (time.perf_counter_ns() - start) / 1e6
                    if index:
                        samples[label].append(elapsed)
                programs.reverse()
            medians = {label: statistics.median(values) for label, values in samples.items()}
            print(json.dumps(dict(kind=kind, records=args.count, samples_ms=samples,
                                  median_ms=medians, speedup=medians["before"]/medians["after"])))


if __name__ == "__main__":
    main()

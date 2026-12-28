"""Compare two release binaries with the same UDP workload on Linux."""
import argparse
import json
import os
from pathlib import Path
import socket
import statistics
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
CASES = {"cached": [], "local": [], "codes": [], "marks": [], "marks-small": [],
         "regex-hit": [], "regex-miss": [],
         "svcb": ["--forward-svcb"], "https": ["--forward-https"], "alpn": ["--forward-alpn"],
         "txt-long": ["--forward-txt-long"], "txt-mixed": ["--forward-txt-mixed"],
         "txt": ["--forward-txt"], "srv": ["--forward-srv"], "naptr": ["--forward-naptr"],
         "forward": ["--forward"], "multi": ["--forward-multi"]}


def pin(cores):
    return ["taskset", "-c", ",".join(map(str, cores))]


def wait_ready(proc, marker, log):
    deadline = time.monotonic() + 5
    while proc.poll() is None and time.monotonic() < deadline:
        if marker in os.pread(log.fileno(), 65536, 0):
            return
        time.sleep(0.01)
    raise RuntimeError(os.pread(log.fileno(), 65536, 0).decode(errors="replace"))


def trial(case, engine, binary, client, cores, wildcard=False):
    source = "forward.yaml" if CASES[case] else "core.yaml"
    cfg = (ROOT / "examples" / source).read_text().replace("level: warn", "level: info")
    if case in ("local", "codes", "marks", "marks-small", "regex-hit", "regex-miss"):
        cached = "      - exec: $local_cache\n      - matches: has_resp\n        exec: accept\n"
        if cfg.count(cached) != 1:
            raise ValueError("unexpected cache rules in core.yaml")
        cfg = cfg.replace(cached, "")
        if case in ("marks", "marks-small"):
            count = 256 if case == "marks" else 2
            values = " ".join(map(str, range(count)))
            needle = "matches: qname domain:local.test"
            if cfg.count(needle) != 1:
                raise ValueError("unexpected local rule in core.yaml")
            cfg = cfg.replace(needle, f"exec: mark {values}\n      - matches: mark {count-1}")
        if case in ("regex-hit", "regex-miss"):
            names = [f"regexp:^host{i:03}[.]test$" for i in range(256)]
            if case == "regex-hit":
                names[-1] = "regexp:^local[.]test$"
            needle = "matches: qname domain:local.test"
            if cfg.count(needle) != 1 or cfg.count("plugins:\n") != 1:
                raise ValueError("unexpected plugin list in core.yaml")
            provider = "  - tag: sites\n    type: domain_set\n    args:\n      exps: "
            cfg = cfg.replace("plugins:\n", "plugins:\n" + provider + json.dumps(names) + "\n")
            condition = "qname $sites" if case == "regex-hit" else "!qname $sites"
            cfg = cfg.replace(needle, "matches: " + json.dumps(condition))
        if case == "codes":
            # Put the A record last to measure a full scan on the old build.
            codes = " ".join(map(str, range(4096, 0, -1)))
            needle = "matches: qname domain:local.test"
            if cfg.count(needle) != 1:
                raise ValueError("unexpected local rule in core.yaml")
            cfg = cfg.replace(needle, "matches: qtype " + codes)
    env = {k: v for k, v in os.environ.items() if not k.startswith("MOSDNS_")}
    env["MOSDNS_BENCH_JSON"] = "1"
    with socket.socket(type=socket.SOCK_DGRAM) as dns, socket.socket(type=socket.SOCK_DGRAM) as up:
        for sock, default, key in ((dns, 5353, "PORT"), (up, 5301, "UPSTREAM")):
            host = "0.0.0.0" if wildcard and key == "PORT" else "127.0.0.1"
            sock.bind((host, 0))
            port = str(sock.getsockname()[1])
            env["MOSDNS_BENCH_" + key] = port
            addr = f"127.0.0.1:{default}"
            if cfg.count(addr) != 1:
                raise ValueError(f"unexpected address in {source}")
            cfg = cfg.replace(addr, host + ":" + port)
    workers = 2 if case == "multi" else 1
    with tempfile.NamedTemporaryFile(suffix=".yaml") as config, tempfile.TemporaryFile() as log:
        config.write(cfg.encode())
        config.flush()
        server = pin(cores[2-workers:2]) + [binary, "start", "--cpu", str(workers), "-c", config.name]
        with subprocess.Popen(server, stdout=log, stderr=subprocess.STDOUT, env=env) as proc:
            try:
                wait_ready(proc, b"udp server started" if engine == "go" else b"native UDP", log)
                out = subprocess.check_output(pin(cores[2:4]) + [client] + CASES[case], env=env,
                                              timeout=30)
                result = json.loads(out)
                fields = Path(f"/proc/{proc.pid}/stat").read_text().rsplit(")", 1)[1].split()
                result["server_cpu_s"] = sum(map(int, fields[11:13])) / os.sysconf("SC_CLK_TCK")
                if proc.poll() is not None:
                    raise RuntimeError("server quit during benchmark")
                return result
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", help="Go binary or previous Rust binary with --baseline-rust")
    parser.add_argument("--baseline-rust", action="store_true", help="compare two Rust builds")
    parser.add_argument("rust")
    parser.add_argument("--client", default=str(ROOT / "target/release/examples/udp_bench"))
    parser.add_argument("--wildcard", action="store_true",
                        help="listen on all interfaces during each trial (use an isolated network)")
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--cases", nargs="+", choices=CASES, default=["cached", "local", "forward", "multi"])
    args = parser.parse_args()
    cores = sorted(os.sched_getaffinity(0))
    if len(cores) < 4 or args.rounds < 1:
        parser.error("requires four available logical CPUs and at least one round")
    before, after = ("before", "after") if args.baseline_rust else ("go", "rust")
    binaries = {before: args.baseline, after: args.rust}
    for case in args.cases:
        runs = {engine: [] for engine in binaries}
        for index in range(args.rounds):
            for engine in (reversed(runs) if index % 2 else runs):
                result = trial(case, engine, binaries[engine], args.client, cores, args.wildcard)
                if args.wildcard:
                    result["wildcard"] = True
                runs[engine].append(result)
                print(json.dumps(dict(case=case, engine=engine, trial=index+1, **result)), flush=True)
        summary = {}
        for engine, rows in runs.items():
            summary[engine] = {
                "median_" + key: statistics.median(row[key] for row in rows)
                for key in ("qps", "batch_p50_us", "batch_p99_us")
            }
            summary[engine]["mean_cpu_s"] = statistics.mean(row["server_cpu_s"] for row in rows)
        ratio = summary[after]["median_qps"] / summary[before]["median_qps"]
        result = {"case": case, "summary": summary, f"{after}_over_{before}": ratio}
        if args.wildcard:
            result["wildcard"] = True
        print(json.dumps(result), flush=True)


if __name__ == "__main__":
    main()

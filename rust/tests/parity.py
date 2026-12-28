"""Differential tests against the Go CLI. No network access beyond loopback."""
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest

GO, RUST = (str(Path(sys.argv.pop(1)).resolve()) for _ in range(2))
ENV = dict(os.environ, MOSDNS_WORKERS="1", MOSDNS_TEST_MODE="compare")
ENV.pop("MOSDNS_GO", None)


def resolve(binary, plugins, queries):
    with socket.socket(type=socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        addr = probe.getsockname()
    server = dict(type="udp_server", args=dict(entry="main", listen=f"127.0.0.1:{addr[1]}"))
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "test.yaml"
        path.write_text(json.dumps(dict(plugins=[*plugins, server])))
        proc = subprocess.Popen([binary, "start", "-c", path], cwd=folder, env=ENV,
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            with socket.socket(type=socket.SOCK_DGRAM) as s:
                # Wait for binding without sending a query that could warm a cache.
                for _ in range(100):
                    if proc.poll() is not None:
                        raise AssertionError(proc.stderr.read())
                    with socket.socket(type=socket.SOCK_DGRAM) as check:
                        try:
                            check.bind(addr)
                        except OSError:
                            break
                    time.sleep(.01)
                s.settimeout(2)
                results = []
                for i, (label, qtype) in enumerate(queries):
                    name = b"".join(bytes([len(v)]) + v.encode() for v in label.split(".")) + bytes(1)
                    question = name + struct.pack("!HH", qtype, 1)
                    s.sendto(struct.pack("!6H", i, 256, 1, 0, 0, 0) + question, addr)
                    data, peer = s.recvfrom(4096)
                    if peer != addr or int.from_bytes(data[:2], "big") != i:
                        raise AssertionError("unexpected peer or DNS ID")
                    if data[12:12+len(question)] != question:
                        raise AssertionError("question mismatch")
                    # These cases have at most one address record. Compare
                    # decoded fields so name compression choices can differ.
                    _, flags, qd, an, ns, ar = struct.unpack_from("!6H", data)
                    rr = None
                    if an:
                        size = 4 if qtype == 1 else 16
                        rr = struct.unpack_from("!HHIH", data, len(data)-size-10), data[-size:]
                    results.append((flags, qd, an, ns, ar, rr))
                return results
        finally:
            proc.terminate()
            proc.wait(timeout=3)
            proc.stderr.close()


def sequence(tag, *steps):
    return dict(type="sequence", tag=tag,
                args=[dict(exec=s) if isinstance(s, str) else s for s in steps])


class Parity(unittest.TestCase):
    def compare(self, plugins, queries=(("local.test", 1),)):
        expected = resolve(GO, plugins, queries)
        self.assertEqual(resolve(RUST, plugins, queries), expected)
        return expected

    def test_control_flow(self):
        for op in ("jump child", "goto child", "$child"):
            for end in ("return", "accept", "reject 3", "goto other", "mark 4"):
                with self.subTest(op=op, end=end):
                    self.compare([
                        sequence("other", "reject 2"),
                        sequence("child", "black_hole 192.0.2.1", end),
                        sequence("main", op, "reject 5"),
                    ])

    def test_ttl_and_matchers(self):
        self.compare([
            sequence("child", dict(matches=["env MOSDNS_TEST_MODE compare", "qclass 1", "random 1"],
                                   exec="mark 1 2"), "return"),
            sequence("main", "jump child",
                     dict(matches=["mark 2", "!random 0"], exec="black_hole 192.0.2.1 2001:db8::1"),
                     dict(matches=["has_wanted_ans", "rcode 0"], exec="ttl 15-30"),
                     dict(matches="qtype 28", exec="drop_resp"),
                     dict(matches="!has_resp", exec="reject 3")),
        ], [("local.test", 1), ("local.test", 28), ("other.test", 16)])

    def test_cache_miss_with_existing_response(self):
        for call, cached_ttl in (("jump child", 60), ("$child", 300)):
            with self.subTest(call=call):
                results = self.compare([
                    dict(type="cache", tag="shared", args=dict(size=1024)),
                    sequence("peek", "$shared"),
                    sequence("child", "$shared", "return"),
                    sequence("main", "$peek", dict(matches="has_resp", exec="accept"),
                             "black_hole 192.0.2.3", call, "ttl 60"),
                ], [("local.test", 1)] * 2)
                self.assertEqual([r[-1][0][2] for r in results], [60, cached_ttl])

    def test_cache_across_jump(self):
        results = self.compare([
            sequence("child", "cache 1024", dict(matches="has_resp", exec="reject 3")),
            sequence("main", "jump child", "black_hole 192.0.2.1", "ttl 60"),
        ], [("local.test", 1)] * 2)
        self.assertEqual([r[0] & 15 for r in results], [0, 3])


if __name__ == "__main__":
    unittest.main()

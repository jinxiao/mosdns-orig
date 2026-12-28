"""Run against a built native binary on Linux. Uses only loopback sockets."""
import contextlib
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest

BINARY = str(Path(sys.argv.pop(1)).resolve())
ENV = dict(os.environ, MOSDNS_WORKERS="2")
ENV.pop("MOSDNS_GO", None)


def local_socket():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    s.settimeout(2)
    return s


def query(i, name=b"test", qtype=1, edns=True):
    return (struct.pack("!6H", i, 0x110, 1, 0, 0, edns) +
            bytes([len(name)]) + name + b"\0" + struct.pack("!HH", qtype, 1) +
            (bytes.fromhex("00002904d0000080000000") if edns else b""))


def response(data, flags=0x8180, ttl=30):
    # Our forwarded queries carry one empty OPT.
    return (data[:2] + struct.pack("!5H", flags, 1, 1, 0, 0) + data[12:-11] +
            struct.pack("!HHHIH4B", 0xc00c, 1, 1, ttl, 4, 192, 0, 2, 2))


@contextlib.contextmanager
def running(rules, upstream="", listen="127.0.0.1", limit=64):
    with local_socket() as probe:
        port = probe.getsockname()[1]
    with tempfile.TemporaryDirectory() as folder:
        config = Path(folder) / "test.yaml"
        config.write_text(f"""plugins:
{upstream}
  - tag: main
    type: sequence
    args:
{rules}
  - type: udp_server
    args:
      listen: "{listen}:{port}"
      entry: main
      max_concurrent: {limit}
""")
        p = subprocess.Popen([BINARY, "start", "-c", config], env=ENV, stderr=subprocess.PIPE)
        try:
            import select
            assert select.select([p.stderr], [], [], 5)[0], "startup timeout"
            line = p.stderr.readline()
            assert b"native UDP" in line, line
            yield port
        finally:
            p.terminate()
            p.wait(timeout=3)
            p.stderr.close()


def forward(*endpoints, options="", timeout=500):
    return f"""  - tag: up
    type: forward
    args:
      timeout_ms: {timeout}
{options}
      upstreams:
""" + "".join(f'        - addr: "127.0.0.1:{s.getsockname()[1]}"\n' for s in endpoints)


class UDP(unittest.TestCase):
    def test_source_flags_and_rules(self):
        rules = """      - matches: ["qname domain:test", "!qtype 16"]
        exec: black_hole 192.0.2.1 2001:db8::1
      - matches: "!has_resp"
        exec: reject 3"""
        for listen in ("0.0.0.0", ""):
            with running(rules, listen=listen) as port, local_socket() as s:
                s.connect(("127.0.0.2", port))
                for kind in (1, 28, 16):
                    s.send(query(77, b"TeSt", kind))
                    d = s.recv(2048)
                    self.assertEqual(d[:4], bytes.fromhex("004d8113" if kind == 16 else "004d8110"))
                    self.assertEqual(d[-11:], bytes.fromhex("00002904b0000080000000"))
                    self.assertEqual(d[7], int(kind != 16))
                s.send(query(78, b"nottest", edns=False))
                self.assertEqual(s.recv(512)[3] & 15, 3)

    def test_coalesce_validate_cache_and_expire(self):
        rules = """      - exec: cache 100
      - matches: has_resp
        exec: accept
      - exec: $up"""
        with local_socket() as up, running(rules, forward(up)) as port, local_socket() as s:
            s.connect(("127.0.0.1", port))
            for i in range(12):
                s.send(query(i))
            packet, addr = up.recvfrom(2048)
            time.sleep(.05)
            wrong = bytes([packet[0] ^ 1]) + packet[1:]
            up.sendto(response(wrong, flags=0x8183), addr)
            up.sendto(response(packet.replace(b"test", b"fake"), flags=0x8183), addr)
            up.sendto(response(packet, ttl=1), addr)
            ids = set()
            for _ in range(12):
                d = s.recv(2048)
                ids.add(int.from_bytes(d[:2], "big"))
                self.assertEqual(d[3] & 15, 0)
                self.assertIn(bytes([192, 0, 2, 2]), d)
            self.assertEqual(ids, set(range(12)))
            s.send(query(77))
            self.assertEqual(s.recv(2048)[:2], b"\x00M")
            up.settimeout(.1)
            with self.assertRaises(TimeoutError):
                up.recv(2048)
            time.sleep(1.05)
            up.settimeout(2)
            s.send(query(88))
            packet, addr = up.recvfrom(2048)
            up.sendto(response(packet), addr)
            self.assertEqual(s.recv(2048)[:2], b"\x00X")

    def test_resume_nested_sequence_with_one_permit(self):
        # The child caches its own answer before the parent forwards again.
        child = """  - tag: child
    type: sequence
    args:
      - exec: cache 100
      - matches: has_resp
        exec: accept
      - exec: $up
"""
        rules = """      - exec: $child
      - matches: has_resp
        exec: $up"""
        with local_socket() as up, running(rules, forward(up) + child, limit=1) as port, local_socket() as s:
            s.connect(("127.0.0.1", port))
            for i in (1, 2):
                s.send(query(i))
                if i == 1:
                    packet, addr = up.recvfrom(2048)
                    up.sendto(response(packet), addr)
                packet, addr = up.recvfrom(2048)
                up.sendto(response(packet, flags=0x8183), addr)
                reply = s.recv(2048)
                self.assertEqual((reply[1], reply[3] & 15), (i, 3))

    def test_saturated_recovery(self):
        rules = """      - matches: qname full:slow
        exec: $up
      - matches: qname full:fast
        exec: black_hole 192.0.2.1"""
        with local_socket() as up, running(rules, forward(up), limit=1) as port, local_socket() as s:
            s.connect(("127.0.0.1", port))
            s.send(query(1, b"slow"))
            first, old = up.recvfrom(2048)
            s.send(query(2, b"slow"))
            s.send(query(3, b"fast"))
            early = [s.recv(2048) for _ in range(2)]
            self.assertEqual({(d[1], d[3] & 15) for d in early}, {(2, 2), (3, 0)})
            d = s.recv(2048)
            self.assertEqual((d[1], d[3] & 15), (1, 2))
            s.send(query(4, b"slow"))
            packet, addr = up.recvfrom(2048)
            up.sendto(response(first, flags=0x8183), old)
            up.sendto(response(packet), addr)
            d = s.recv(2048)
            self.assertEqual((d[1], d[3] & 15), (4, 0))

    def test_truncated_response_uses_tcp(self):
        with local_socket() as up, socket.socket() as tcp, local_socket() as client:
            tcp.bind(up.getsockname())
            tcp.listen()
            tcp.settimeout(2)
            with running("      - exec: $up", forward(up, timeout=1500)) as port:
                client.sendto(query(91), ("127.0.0.1", port))
                packet, addr = up.recvfrom(2048)
                # A truncated packet carrying just the original question.
                tc = packet[:2] + struct.pack("!5H", 0x8380, 1, 0, 0, 0) + packet[12:-11]
                up.sendto(tc, addr)
                stream, _ = tcp.accept()
                with stream:
                    stream.settimeout(2)
                    request = stream.makefile("rb")
                    with request:
                        n = int.from_bytes(request.read(2), "big")
                        reply = response(request.read(n))
                    stream.sendall(struct.pack("!H", len(reply)) + reply)
                d = client.recv(2048)
                self.assertEqual((d[1], d[2] & 2, d[7]), (91, 0, 1))

    @unittest.skipUnless(socket.has_ipv6, "no IPv6")
    def test_ipv6(self):
        with running("      - exec: black_hole 2001:db8::1", listen="[::]") as port:
            with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as client:
                client.settimeout(2)
                client.sendto(query(5, qtype=28), ("::1", port))
                d = client.recv(2048)
                self.assertEqual(d[1], 5)
                self.assertIn(socket.inet_pton(socket.AF_INET6, "2001:db8::1"), d)

    def test_retry_and_race(self):
        for options in ("      strategy: round_robin\n      retries: 1", "      concurrent: 2"):
            with local_socket() as a, local_socket() as b, local_socket() as s, running(
                "      - exec: $up", forward(a, b, options=options, timeout=800)
            ) as port:
                s.sendto(query(9), ("127.0.0.1", port))
                a.recv(2048)
                packet, addr = b.recvfrom(2048)
                b.sendto(response(packet), addr)
                d = s.recv(2048)
                self.assertEqual((d[1], d[3] & 15), (9, 0))


if __name__ == "__main__":
    unittest.main()

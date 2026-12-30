"""Differential tests against the Go CLI. No network access beyond loopback."""
from http.client import HTTPConnection, HTTPSConnection, HTTPResponse
import base64
import gzip
import errno
import ipaddress
import platform
import json
import os
import re
import select
import signal
import shutil
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import unittest

GO, RUST = (str(Path(sys.argv.pop(1)).resolve()) for _ in range(2))
ENV = dict(os.environ, MOSDNS_WORKERS="1", MOSDNS_TEST_MODE="compare")
ENV.pop("MOSDNS_GO", None)
# A static Rust executable can run on a glibc test host.
WORKER_TRACE = sys.platform == "linux" and (sys.maxsize > 2**32
    or platform.machine() in ("i686", "armv7l", "armv8l"))
GNU_PROFILER = (WORKER_TRACE and platform.machine() in ("x86_64", "aarch64")
                and os.getenv("MOSDNS_TEST_LIBC", platform.libc_ver()[0]) == "glibc")


def wait_go_shutdown_handler(port):
    # Go logs UDP readiness and plugin loading before signal.Notify.
    # Only the select in coremain/run.go proves the writer is ready for
    # SIGTERM. Inspect our loopback-only Go fixture, never a live service.
    until = time.monotonic() + 3
    while time.monotonic() < until:
        api = HTTPConnection("127.0.0.1", port, timeout=2)
        try:
            api.request("GET", "/debug/pprof/goroutine?debug=2")
            response = api.getresponse()
            if response.status != 200:
                raise AssertionError(("Go writer profile", response.status))
            if re.search(rb"(?m)^goroutine 1 \[select[^\]]*\]:\n[^\n]+\n\s*[^\n]*/coremain/run\.go:",
                         response.read()):
                return
        finally:
            api.close()
        time.sleep(.01)
    raise AssertionError("Go writer did not enter its signal wait in coremain/run.go")


def resolve(binary, plugins, queries, env=ENV, before=None, after=None, exchange=None, log=None, api_options=None, log_options=None, dotenv=False, dump_path=None, settings=None, inspect_process=None):
    with socket.socket(type=socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        addr = probe.getsockname()
    server = dict(type="udp_server", args=dict(entry="main", listen=f"127.0.0.1:{addr[1]}"))
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "test.yaml"
        config = dict(plugins=[*plugins, server])
        if log:
            config["log"] = dict(file=str(log), **(dict(format="json") if log_options is None else log_options))
        wait_go = dump_path is not None and binary == GO
        if before or after or wait_go or inspect_process:
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]
            config["api"] = dict(http=f"127.0.0.1:{port}", **({"status": False} if api_options is None else api_options))
        if settings:
            config.update(settings)
        path.write_text(json.dumps(config, ensure_ascii=False), encoding="utf-8")
        if dotenv:
            path = Path(folder) / "config.env"
            path.write_text('log.level=info\ninclude="$MOSDNS_DOT_INCLUDE"\n')
            env = dict(env, MOSDNS_DOT_INCLUDE="test.yaml")
        proc = subprocess.Popen([binary, "start", "-c", path], cwd=folder, env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        try:
            with socket.socket(type=socket.SOCK_DGRAM) as s:
                # Don't bind the same address while the server is starting.
                marker = b"native UDP" if binary == RUST else b"udp server started"
                logs = bytearray()
                end = time.monotonic() + 5
                if log:
                    marker = b"udp server started"
                while marker not in logs:
                    if log:
                        if time.monotonic() >= end or proc.poll() is not None:
                            raise AssertionError(("log startup failed", logs))
                        time.sleep(.01)
                        logs = log.read_bytes() if log.exists() else b""
                        continue
                    if not select.select([proc.stdout], [], [], max(0, end-time.monotonic()))[0]:
                        raise AssertionError(("startup timeout", logs))
                    data = os.read(proc.stdout.fileno(), 8192)
                    if not data:
                        raise AssertionError(logs)
                    logs.extend(data)
                if before or after or wait_go or inspect_process:
                    until = time.monotonic() + 3
                    while True:
                        try:
                            with socket.create_connection(("127.0.0.1", port), timeout=1):
                                break
                        except ConnectionRefusedError:
                            if time.monotonic() >= until:
                                raise
                            time.sleep(.01)
                if wait_go:
                    wait_go_shutdown_handler(port)
                if before:
                    before(port)
                s.settimeout(2)
                if exchange:
                    exchange(s, addr)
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
                    if an and qtype == 12:
                        # This PTR target and reverse question have no suffix
                        # in common. Compare the TTL, class and target.
                        offset = 12+len(question)
                        offset += 2 if data[offset] == 192 else (len(question)-4)
                        rr = struct.unpack_from("!HHIH", data, offset), data[offset+10:]
                    elif an:
                        size = 4 if qtype == 1 else 16
                        rr = struct.unpack_from("!HHIH", data, len(data)-size-10), data[-size:]
                    results.append((flags, qd, an, ns, ar, rr))
                if inspect_process:
                    inspect_process(port, proc.pid)
                if after:
                    after(port)
                return results
        finally:
            verify_dump = dump_path is not None and sys.exc_info()[0] is None
            proc.terminate()
            try:
                code = proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
            finally:
                proc.stdout.close()
            if verify_dump:
                if code != 0:
                    raise AssertionError((binary, "cache writer exit", code))
                with Path(dump_path).open("rb") as snapshot:
                    if snapshot.read(2) != b"\x1f\x8b":
                        raise AssertionError((binary, "invalid cache dump header"))


def sequence(tag, *steps):
    return dict(type="sequence", tag=tag,
                args=[dict(exec=s) if isinstance(s, str) else s for s in steps])


def geo_field(n, data):
    size = len(data)
    length = bytearray()
    while size >= 128:
        length.append(128 | (size & 127))
        size >>= 7
    length.append(size)
    return bytes([n * 8 + 2]) + length + data


class Parity(unittest.TestCase):
    def compare(self, plugins, queries=(("local.test", 1),)):
        expected = resolve(GO, plugins, queries)
        self.assertEqual(resolve(RUST, plugins, queries), expected)
        return expected

    @staticmethod
    def status_request(port, path, payload=None, headers=None):
        c = HTTPConnection("127.0.0.1", port, timeout=3)
        try:
            body = payload if isinstance(payload, bytes) else json.dumps(payload)
            c.request("POST" if payload is not None else "GET", "/status"+path,
                      body if payload is not None else None,
                      {"Content-Type": "application/json", **(headers or {})})
            r = c.getresponse()
            return r.status, dict((k.lower(), v) for k, v in r.getheaders()), r.read()
        finally:
            c.close()

    def test_status_asset_ranges(self):
        paths = ["", "/", "/app.js", "/flow.js", "/style.css"]
        cases = [{}, {"If-Match": '"absent"'}, {"If-Match": "*"},
                 {"If-None-Match": "*"}, {"If-None-Match": 'W/"other"'},
                 {"If-Match": '"abc"', "If-None-Match": "*"},
                 {"If-None-Match": '"x,y", *', "Range": "bytes=0-1"},
                 {"If-None-Match": '"*"'},
                 {"If-None-Match": '"missing"', "Range": "bytes=3-5"},
                 {"If-Modified-Since": "Sun, 06 Nov 1994 08:49:37 GMT"},
                 {"If-Range": '"missing"', "Range": "bytes=0-1"},
                 {"If-Range": "Sun, 06 Nov 1994 08:49:37 GMT", "Range": "bytes=bad"}]
        cases.extend({"Range": r} for r in [
            "bytes=0-4", "bytes= 3 - 7 ", "bytes=+3-+7", "bytes=5-",
            "bytes=0-999999", "bytes=-5", "bytes=-999999", "bytes=-0",
            "bytes=0-1,5-8", "bytes=2-4,2-4,-3", "bytes=0-,-1", "bytes=,,",
            "bytes=0-3,999999-", "bytes=999999-", "bytes=999999-,1000000-",
            "bytes=-", "bytes=-x", "bytes=1-0", "bytes=1", "items=0-3",
            "bytes=1-9223372036854775808", "bytes=0-1,bad",
            "bytes=0-1,999999-\xff", "bytes=0-1,4-\xff",
            "bytes=" + ",".join(["0-1"] * 200), "bytes=" + "0-1," * 200,
        ])

        def run(binary):
            result = []
            def check(port):
                for path in paths:
                    for headers in cases:
                        status, h, body = self.status_request(port, path, headers=headers)
                        mime = h.get("content-type", "")
                        if mime.startswith("multipart/byteranges"):
                            boundary = mime.split("boundary=", 1)[1]
                            self.assertEqual(len(boundary), 60)
                            body = body.replace(boundary.encode(), b"B" * 60)
                            mime = "multipart/byteranges"
                        fields = tuple(h.get(k) for k in (
                            "content-length", "accept-ranges", "content-range", "cache-control",
                            "referrer-policy", "content-security-policy", "x-content-type-options"))
                        result.append((status, mime, fields, body))
            resolve(binary, [sequence("main", "reject 3")], [], before=check,
                    api_options=dict(status=True))
            return result

        expected, actual = run(GO), run(RUST)
        self.assertEqual(len(expected), len(paths) * len(cases))
        for i, (go, rust) in enumerate(zip(expected, actual, strict=True)):
            with self.subTest(path=paths[i // len(cases)], headers=cases[i % len(cases)]):
                self.assertEqual(go[:3], rust[:3])
                self.assertEqual(go[3], rust[3])

    def test_status_graph_and_trace(self):
        def run(binary, details):
            results = []
            def check(port):
                for path in ["", "/", "/app.js", "/flow.js", "/style.css", "/graph", "/upstreams"]:
                    code, headers, body = self.status_request(port, path)
                    self.assertEqual(code, 200)
                    self.assertEqual(headers["cache-control"], "no-store")
                    self.assertEqual(headers["referrer-policy"], "no-referrer")
                    self.assertEqual(headers["x-content-type-options"], "nosniff")
                    self.assertIn("frame-ancestors 'none'", headers["content-security-policy"])
                    if path in ("/graph", "/upstreams"):
                        self.assertNotIn(b"private", body)
                        self.assertNotIn(b"unreachable", body)
                        self.assertNotIn(b"hidden.example", body)
                        self.assertEqual(b"resolver.example" in body, details)
                        results.append(json.loads(body))
                    else:
                        results.append(body)
                for name, qtype in [("TEST.Example.", "A"), ("test.example", "A"),
                                    ("tést.example", "AAAA"), ("other.test", "NS"),
                                    ("another.test", "CNAME")]:
                    code, _, body = self.status_request(port, "/trace", dict(entry=0, name=name, type=qtype))
                    self.assertEqual(code, 200, body)
                    value = json.loads(body)
                    self.assertGreaterEqual(value.pop("elapsedMs"), 0)
                    results.append(value)
                self.assertEqual(results[7]["source"], {"kind": "local"})
                self.assertEqual(results[8]["source"], {"kind": "cache", "plugin": "store"})
            plugins = [
                dict(tag="unreachable", type="sequence", args=[dict(exec="reject")]),
                dict(tag="domains", type="domain_set", args=dict(exps=["full:test.example","keyword:/private/file"])),
                dict(tag="store", type="cache", args=dict(size=1024)),
                dict(tag="remote", type="forward", args=dict(upstreams=[
                    dict(addr="https://private-user:private-pass@resolver.example/private?key=private", tag="dns"),
                    dict(addr="https://hidden.example", tag="other")])),
                sequence("local", "black_hole 192.0.2.9 2001:db8::1"),
                sequence("backup", "reject 3"),
                dict(tag="pick", type="fallback", args=dict(primary="local", secondary="backup")),
                sequence("main", "query_trace", "$store", dict(matches="has_resp", exec="accept"),
                         dict(matches=["qname $domains", "!client_ip 127.0.0.0/8"], exec="$remote dns"),
                         dict(matches=["qtype 2 5"], exec="reject 3"), "$pick"),
            ]
            resolve(binary, plugins, [], after=check, api_options={"status_details": details})
            return results
        self.maxDiff = 3500
        for details in (False, True):
            with self.subTest(details=details):
                expected, actual = run(GO, details), run(RUST, details)
                for i, item in enumerate(expected):
                    self.assertEqual(item, actual[i], f"status response {i}")

    def test_status_validation_and_limits(self):
        payload = dict(entry=0, name="local.test")
        def check(port):
            for bad in [dict(payload, name="127.0.0.1"), dict(payload, name="bad..test"),
                        dict(payload, extra=True), dict(payload, entry=-1), dict(payload, type="ANY"),
                        dict(payload, name="a"*2049), b'{}{}', dict(name="local.test")]:
                self.assertEqual(self.status_request(port, "/trace", bad)[0], 400)
            for headers, code in [({"Origin": "https://outside.example"}, 403),
                                  ({"Sec-Fetch-Site": "same-site"}, 403),
                                  ({"Content-Type": "text/plain"}, 415),
                                  ({"Origin": f"http://127.0.0.1:{port}"}, 200)]:
                status, _, body = self.status_request(port, "/trace", payload, headers)
                self.assertEqual(status, code)
                if code == 200:
                    data = json.loads(body)
                    self.assertTrue(data["truncated"])
                    self.assertEqual(len(data["events"]), 1024)
                    self.assertEqual(data["source"]["kind"], "entry")
        for binary in (GO, RUST):
            with self.subTest(binary=binary):
                plugins = [sequence("main", *(["mark 1"] * 1025))]
                resolve(binary, plugins, [], after=check, api_options=dict(status=True))
                def disabled(port):
                    self.assertNotIn(b'"plugins"', self.status_request(port, "/graph")[2])
                resolve(binary, plugins, [], after=disabled)

    def test_status_trace_headers(self):
        cases = [{"Content-Type": value} for value in (
            "application/json", "text/json", "APPLICATION/json", "application/json; charset=UTF-8",
            "application/json; charset", "application/json; charset=",
            "application/json; charset=UTF-8; charset=utf-8", "application/json; a=1; A=1",
            "application/json; a=1; A=2", "application/json;;", "application/json;",
            "application/json ; foo=bar", "application/json ; foo==bar", "application/ json",
            "application /json", "application/json\t;\tfoo=1", 'application/json; x="a b"',
            r'application/json; x="a\"b"', 'application/json; x="bad', "application/json; a=1; a=2; c",
            "application/json, text/plain", "application/json; charset=GBK",
            'application/json; x="a;b"; x="b"', "application/json; abc*0=a; abc*1=b",
            r'application/json; x="a\;b"; x="a;b"', 'application/json; a="";a=1',
            'application/json; a="\xe9";a="\xf1"', 'application/json; a="\xe9";a="\xe9"',
            'application/json; \xe9=4', 'application/json; x="a"; bad; x=b', 'application/json; x*0=a; X*0=b',
        )]
        cases += [{"Sec-Fetch-Site": v} for v in ("none", "same-origin", "cross-site", "same-site", "bad", "")]
        cases += [{"Origin": v} for v in ("null", "https://outside.test", "")]
        cases += [{"Sec-Fetch-Site": "", "Origin": "https://outside.test"}]
        def run(binary):
            results = []
            def check(port):
                for h in cases:
                    code, headers, body = self.status_request(port, "/trace", dict(entry=0, name="test"), h)
                    if code == 200:
                        body = json.loads(body)
                        body.pop("elapsedMs")
                    keys = ("content-type", "x-content-type-options", "cache-control",
                            "content-security-policy", "referrer-policy")
                    results.append((code, [headers.get(k) for k in keys], body))
                client = HTTPConnection("127.0.0.1", port, timeout=3)
                try:
                    body = b'{"entry":0,"name":"test"}'
                    client.putrequest("POST", "/status/trace")
                    client.putheader("Content-Type", "application/json")
                    client.putheader("Content-Length", str(len(body)))
                    client.putheader("Origin", "https://outside.test")
                    client.putheader("Sec-Fetch-Site", "")
                    client.putheader("Sec-Fetch-Site", "same-origin")
                    client.endheaders(body)
                    self.assertEqual(client.getresponse().status, 403)
                finally:
                    client.close()
            resolve(binary, [sequence("main", "reject 3")], [], before=check, api_options=dict(status=True))
            return results
        for case, expected, actual in zip(cases, run(GO), run(RUST), strict=True):
            with self.subTest(case=case):
                self.assertEqual(expected, actual)

    def test_status_trace_json_fields(self):
        cases = [
            (200, dict(Entry=0, NAME="local.test", tyPe="AAAA")),
            (200, dict(entry=0, name="local.test", type=None)),
            (200, b'{"entry":1,"entry":0,"name":"hi","type":"NS","Type":null}'),
            (200, b'{"entry":-1,"ENTRY":0,"name":"a","Name":"b","NAME":null}'),
            (200, b'{"entry":-0,"name":"ok","type":"bad","type":"CNAME"}'),
            (200, b'{"entry":0,"Entry":null,"name":"ok"}'),
            (400, dict(entry=0, name=None)), (400, dict(entry=0)),
            (400, dict(entry=None, name="local.test")),
            (400, dict(entry=0, name="local.test", other=None)),
            (400, b'{"entry":0,"entry":-1,"name":"ok"}'),
            (400, b'{"entry":-0.0,"name":"ok"}'),
            (400, b'{"entry":0e0,"name":"ok"}'),
            (400, b'{"entry":"0","entry":0,"name":"ok"}'),
            (400, b'{"entry":0,"name":false,"NAME":"ok"}'),
        ]
        def run(binary):
            results = []
            def check(port):
                for expected, payload in cases:
                    code, _, body = self.status_request(port, "/trace", payload)
                    self.assertEqual(code, expected, (binary, payload, body))
                    if code == 200:
                        body = json.loads(body)
                        body.pop("elapsedMs")
                    results.append(body)
            resolve(binary, [sequence("main", "reject 3")], [], after=check, api_options=dict(status=True))
            return results
        self.assertEqual(run(GO), run(RUST))

    def test_status_transport_truncation(self):
        def run(binary):
            results = []
            def check(port):
                for index in [0, 1]:
                    for name in ["test.example", "err.example"]:
                        code, _, body = self.status_request(port, "/trace", dict(entry=index, name=name))
                        self.assertEqual(code, 200)
                        data = json.loads(body)
                        data.pop("elapsedMs")
                        results.append(data)
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]
            plugins = [
                sequence("main", dict(matches="qname err.example", exec="reject 23"),
                         dict(matches="!has_resp", exec="black_hole " + " ".join(f"192.0.2.{i}" for i in range(1, 32)))),
                dict(type="tcp_server", args=dict(entry="main", listen=f"127.0.0.1:{port}")),
            ]
            resolve(binary, plugins, [], after=check, api_options={})
            self.assertEqual([len(v["records"]) for v in results], [31, 0, 30, 0])
            self.assertEqual([v["truncated"] for v in results], [False, False, True, False])
            self.assertEqual(results[-1]["rcode"], "BADCOOKIE")
            return results
        self.assertEqual(run(GO), run(RUST))

    def test_status_trace_octet_limit(self):
        from concurrent.futures import ThreadPoolExecutor
        # The status API reads the in-memory answer, bypassing client packing.
        with socket.socket(type=socket.SOCK_DGRAM) as up:
            up.bind(("127.0.0.1", 0))
            up.settimeout(2)
            plugins = [sequence("main", f"forward 127.0.0.1:{up.getsockname()[1]}"),
                       dict(type="tcp_server", args=dict(entry="main", listen="127.0.0.1:0"))]
            def check(port):
                with ThreadPoolExecutor(max_workers=1) as pool:
                    for entry in (0, 1):
                        for kind, prefix in [(256, b"\0\1\0\2"), (257, b"\0\5issue")]:
                            trace = pool.submit(self.status_request, port, "/trace", dict(entry=entry, name="test"))
                            query, peer = up.recvfrom(2048)
                            answer = bytes.fromhex("c00c000100010000001e0004c0000201")
                            value = prefix + b"x"*1026
                            additional = struct.pack("!HHHIH", 0xc00c, kind, 1, 120, len(value)) + value
                            fields = struct.pack("!5H", 0x8180, 1, 1, 0, 1)
                            up.sendto(query[:2] + fields + query[12:22] + answer + additional, peer)
                            code, _, body = trace.result()
                            self.assertEqual(code, 200)
                            result = json.loads(body)
                            self.assertEqual(result["answers"], ["192.0.2.1"])
                            self.assertEqual(result["truncated"], entry == 1)
            for binary in (GO, RUST):
                with self.subTest(binary=binary):
                    resolve(binary, plugins, [], after=check, api_options=dict(status=True))

    def test_status_forward_stats(self):
        from concurrent.futures import ThreadPoolExecutor
        with socket.socket(type=socket.SOCK_DGRAM) as upstream:
            upstream.bind(("127.0.0.1", 0))
            upstream.settimeout(2)
            address = f"127.0.0.1:{upstream.getsockname()[1]}"
            plugins = [dict(type="forward", tag="up", args=dict(upstreams=[dict(addr=address)])),
                       sequence("main", "$up")]
            def run(binary):
                out = []
                def check(port):
                    with ThreadPoolExecutor(max_workers=1) as pool:
                        future = pool.submit(self.status_request, port, "/trace",
                                             dict(entry=0, name="test.example"))
                        data, addr = upstream.recvfrom(4096)
                        # Decimal DNS escapes and IPv4-mapped AAAA values follow Go's display.
                        name = b"\x03a \x80\x07example\0"
                        alias = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 30, len(name)) + name
                        mapped = ipaddress.IPv6Address("::ffff:192.0.2.1").packed
                        answer = name + struct.pack("!HHIH", 28, 1, 20, 16) + mapped
                        question = data[12:12+len(b"\x04test\x07example\0")+4]
                        upstream.sendto(data[:2] + struct.pack("!5H", 0x8180, 1, 2, 0, 0) +
                                        question + alias + answer, addr)
                        code, _, body = future.result()
                    self.assertEqual(code, 200)
                    result = json.loads(body)
                    result.pop("elapsedMs")
                    self.assertEqual(result["answers"], [r"a\ \128.example.", "192.0.2.1"])
                    self.assertEqual(result["source"], dict(kind="upstream", plugin="up", index=0, address="udp://"+address))
                    row, = json.loads(self.status_request(port, "/upstreams")[2])
                    self.assertEqual(row["queries"], 1)
                    self.assertGreater(row.pop("avgLatencyMs"), 0)
                    out.extend([result, row])
                    with ThreadPoolExecutor(max_workers=1) as pool:
                        future = pool.submit(self.status_request, port, "/trace",
                                             dict(entry=0, name="test.example"))
                        data, addr = upstream.recvfrom(4096)
                        records = b"".join(bytes.fromhex("c00c000100010000001e0004c00002") + bytes([i])
                                           for i in range(1, 32))
                        opt = bytes.fromhex("00002904b0010000000000")
                        upstream.sendto(data[:2] + struct.pack("!5H", 0x8187, 1, 31, 0, 1) +
                                        question + records + opt, addr)
                        code, _, body = future.result()
                    self.assertEqual(code, 200)
                    result = json.loads(body)
                    result.pop("elapsedMs")
                    self.assertTrue(result["truncated"])
                    self.assertEqual(result["rcode"], "BADCOOKIE")
                    self.assertEqual(len(result["records"]), 30)
                    out.append(result)
                resolve(binary, plugins, [], after=check, api_options=dict(status_details=True))
                return out
            self.assertEqual(run(GO), run(RUST))

    @unittest.skipUnless(sys.platform == "linux" and Path("/proc/self/net/netstat").is_file(),
                         "requires Linux procfs")
    def test_metrics_process(self):
        import resource
        ticks = os.sysconf("SC_CLK_TCK")

        def soft(pid, which):
            # Go may raise its own soft descriptor limit during startup.
            n = resource.prlimit(pid, which)[0]
            return float(2**64 - 1 if n == resource.RLIM_INFINITY else n)

        def run(binary):
            metadata = []
            def inspect(port, pid):
                stat = Path(f"/proc/{pid}/stat")
                def times():
                    fields = stat.read_text().rsplit(")", 1)[1].split()
                    boot = int(re.search(r"(?m)^btime (\d+)", Path("/proc/stat").read_text())[1])
                    return (int(fields[11]) + int(fields[12])) / ticks, boot + int(fields[19]) / ticks

                def network():
                    lines = Path("/proc/self/net/netstat").read_text().splitlines()
                    parts = [line.split()[1:] for line in lines if line.startswith("IpExt:")]
                    return dict(zip(*parts)) if parts else {}

                low = network()
                before, start = times()
                api = HTTPConnection("127.0.0.1", port, timeout=3)
                try:
                    api.request("GET", "/metrics")
                    response = api.getresponse()
                    self.assertEqual(response.status, 200)
                    lines = response.read().decode().splitlines()
                finally:
                    api.close()
                after, end_start = times()
                high = network()
                values = {}
                for line in lines:
                    if line.startswith(("# HELP process_", "# TYPE process_")):
                        if line.split()[2] != "process_threads":
                            metadata.append(line)
                    if line.startswith("process_"):
                        name, value = line.split()
                        self.assertNotIn(name, values)
                        values[name] = float(value)
                if binary == RUST:
                    self.assertGreater(values.pop("process_threads"), 0)
                self.assertIn(values.pop("process_start_time_seconds"), (start, end_start))
                cpu = values.pop("process_cpu_seconds_total")
                self.assertLessEqual(before, cpu)
                self.assertLessEqual(cpu, after)
                self.assertEqual(values.pop("process_virtual_memory_max_bytes"), soft(pid, resource.RLIMIT_AS))
                self.assertEqual(values.pop("process_max_fds"), soft(pid, resource.RLIMIT_NOFILE))
                for direction, key in (("receive", "InOctets"), ("transmit", "OutOctets")):
                    count = values.pop(f"process_network_{direction}_bytes_total")
                    self.assertLessEqual(float(low.get(key, 0)), count)
                    self.assertLessEqual(count, float(high.get(key, 0)))
                for name in ("open_fds", "virtual_memory_bytes", "resident_memory_bytes"):
                    self.assertGreater(values.pop("process_" + name), 0)
                self.assertEqual(values, {})

            resolve(binary, [sequence("main", "reject 3")], [], inspect_process=inspect)
            self.assertEqual(len(metadata), 18)
            return sorted(metadata)
        self.assertEqual(run(GO), run(RUST))

    def test_metrics_negotiation(self):
        proto = "application/vnd.google.protobuf; proto=io.prometheus.client.MetricFamily; encoding="
        cases = [(accept, "identity") for accept in [
            "*/*", "text/plain; version=1.0.0", "text/plain; escaping=values",
            "application/openmetrics-text", "text/plain; version=0.0.4; escaping=allow-utf-8",
            "text/plain; version=1.0.0; escaping=dots", "text/plain; escaping=unknown",
            "text/plain; version=2.0.0; escaping=dots", "application/vnd.google.protobuf",
            proto + "text", proto + "compact-text", proto + "delimited",
            "text/*;version=1.0.0;q=1, text/plain;version=0.0.4;q=0.2",
            "*/*;version=1.0.0;q=1, " + proto + "delimited;q=0.5",
            "text/plain/;version=1.0.0", "text/plain;version=1.0.0=",
            "text/plain/ ;version=1.0.0", "*/ ;version=1.0.0",
            "text/plain//;version=1.0.0", "text/plain;version=1.0.0==",
            "text/plain;version=1.0.0;q=0x1p-1, text/plain;q=0.3",
            "text/plain;version=1.0.0;q=0.5_1, text/plain;q=0.5",
            "text/plain;version=1.0.0;q=+NaN, text/plain;q=0.5",
            "text/plain;version=1.0.0;q=0.3=, text/plain;q=0.5",
            "*;version=1.0.0", "text/plain;\tversion=1.0.0",
            proto + "compact-text;q=0", proto + "delimited; q=0.8, text/plain; q=0.9",
            "text/plain;q=0.1, " + proto + "text; q=0.2; escaping=values",
        ]]
        cases += [("text/plain", encoding) for encoding in [
            "gzip", "gzip,deflate,br,zstd", "identity, gzip", "gzip;q=0.1, zstd;q=0.8",
            "zstd", "*", "GZip", "*;q=0.5, gzip", "gzip;q=0", "gzip; q=0.3, identity;q=0.3",
            "br,\tgzip", "gzip,\tidentity", "deflate;q=bogus, gzip", "gzip; q=.5", "br, gzip;q=1.0, identity;q=0.9",
        ]]
        cases += [(proto + fmt, "gzip") for fmt in ("delimited", "text", "compact-text")]

        # Exercise both sides of Go's insertion-sort and ninther cutoffs.
        # Tied media types and conflicting wildcard priorities are observable.
        offers = ["text/plain;q=0.3", "*;version=1.0.0;q=0.9",
                  "text/*;version=1.0.0;q=0.5", proto + "text;q=0.5",
                  proto + "delimited;q=0.3", "application/json;q=1"]
        for count in (12, 13, 17, 32, 49, 50, 51, 90):
            for start in range(len(offers)):
                cases.append((", ".join(offers[(i + start) % len(offers)]
                                        for i in range(count)), "identity"))

        def run(binary):
            results = []
            def scrape(port):
                client = HTTPConnection("127.0.0.1", port, timeout=3)
                try:
                    for accept, encoding in cases:
                        client.request("GET", "/metrics", headers={"Accept": accept, "Accept-Encoding": encoding})
                        r = client.getresponse()
                        body = r.read()
                        self.assertEqual(r.status, 200)
                        mime = r.getheader("Content-Type")
                        compression = r.getheader("Content-Encoding")
                        if compression == "gzip":
                            body = gzip.decompress(body)
                        results.append((mime, compression, r.getheader("Vary")))
                        if "encoding=delimited" in mime:
                            # Check all length prefixes and the name and label in the counter family.
                            families = []
                            pos = 0
                            while pos < len(body):
                                size = 0
                                for shift in range(0, 35, 7):
                                    byte = body[pos]
                                    pos += 1
                                    size |= (byte & 127) << shift
                                    if byte < 128:
                                        break
                                self.assertGreater(size, 0)
                                families.append(body[pos:pos+size])
                                pos += size
                            self.assertEqual(pos, len(body))
                            counter, = [f for f in families if b"mosdns_metrics_collector_query_total" in f]
                            self.assertIn(b"\x0a\x04name\x12\x05count", counter)
                            self.assertIn(b"\x09" + struct.pack("<d", 0.), counter)
                        elif mime.startswith("application/"):
                            self.assertIn(b"mosdns_metrics_collector_query_total", body)
                            self.assertRegex(body, rb'value:\s*"count"')
                            self.assertRegex(body, rb'sample_count:\s*0')
                            self.assertIn(b"created_timestamp", body)
                            pretty = "encoding=text;" in mime
                            self.assertEqual(b"\nhelp:" in body, pretty)
                            sep = b"\n\n" if pretty else b"\n"
                            self.assertTrue(body.endswith(sep))
                            frames = body.removesuffix(sep).split(sep)
                            self.assertGreater(len(frames), 3)
                            for frame in frames:
                                self.assertTrue(frame.startswith(b"name:"))
                                self.assertNotIn(b"\nname:", frame)
                        else:
                            self.assertIn(b'mosdns_metrics_collector_query_total{name="count"} 0\n', body)
                            # Compare the exact spelling for the inherited memory limit,
                            # including the unlimited sentinel, in both text versions.
                            if sys.platform == "linux" and os.access("/proc/self/limits", os.R_OK):
                                limit, = [line for line in body.splitlines()
                                          if line.startswith(b"process_virtual_memory_max_bytes ")]
                                results[-1] += (limit,)
                        if binary == RUST:
                            self.assertIn(b"tokio_alive_tasks", body)
                finally:
                    client.close()
            resolve(binary, [sequence("main", "metrics_collector count", "reject 3")], [], before=scrape)
            return results
        for case, expected, actual in zip(cases, run(GO), run(RUST), strict=True):
            with self.subTest(case=case):
                self.assertEqual(expected, actual)

    def test_metrics_collector(self):
        def run(binary):
            with socket.socket(type=socket.SOCK_DGRAM) as upstream:
                upstream.bind(("127.0.0.1", 0))
                upstream.settimeout(2)
                plugins = [
                    dict(type="cache", tag="store", args=dict(size=1024)),
                    dict(type="forward", tag="resolver", args=dict(timeout_ms=150, upstreams=[
                        dict(addr="127.0.0.1:1"),
                        dict(addr="127.0.0.1:%d" % upstream.getsockname()[1], tag="used")])),
                    sequence("sub", "metrics_collector inner", "$resolver used"),
                    sequence("main", 'metrics_collector all "queries"', "$store",
                             dict(matches="has_resp", exec="accept"), "$sub"),
                ]
                metrics = {}
                def scrape(port):
                    api = HTTPConnection("127.0.0.1", port, timeout=2)
                    api.request("GET", "/metrics")
                    response = api.getresponse()
                    self.assertEqual(response.status, 200)
                    self.assertIn("text/plain", response.getheader("Content-Type"))
                    for line in response.read().decode().splitlines():
                        if not line.startswith("mosdns_"):
                            continue
                        key, value = line.rsplit(" ", 1)
                        if "_bucket{" in key or "_sum{" in key or "_conn_" in key:
                            self.assertGreaterEqual(float(value), 0)
                            if "_opened_total" in key:
                                self.assertGreaterEqual(float(value), 1)
                            value = 0
                        metrics[key] = float(value)
                    api.close()
                def exchange(client, dest):
                    for i, label in enumerate([b"good", b"good", b"fail"]):
                        pkt = struct.pack("!6H", i, 256, 1, 0, 0, 0) + b"\x04" + label + b"\0\0\x01\0\x01"
                        client.sendto(pkt, dest)
                        if i != 1:
                            data, addr = upstream.recvfrom(4096)
                            if i == 0:
                                upstream.sendto(data[:2] + b"\x81\x83" + data[4:], addr)
                        self.assertEqual(client.recv(4096)[3] & 15, [3, 3, 2][i])
                resolve(binary, plugins, [], exchange=exchange, after=scrape)
                self.assertEqual(metrics['mosdns_cache_hit_total{tag="store"}'], 1)
                self.assertEqual(metrics['mosdns_metrics_collector_err_total{name="inner"}'], 1)
                self.assertEqual(metrics['mosdns_forward_all_failed_total{tag="resolver"}'], 1)
                return metrics
        self.maxDiff = 3000
        self.assertEqual(run(GO), run(RUST))

    def test_lifecycle_log(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            cert, key = self.quic_certificate(root)
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]
            (root / "child.yaml").write_text(json.dumps(dict(plugins=[
                dict(type="cache", tag="c"), sequence("main", "$c", "reject 3")])))
            (root / "include.yaml").write_text("include: [child.yaml]\n")
            (root / "config.yaml").write_text(json.dumps(dict(
                api=dict(http=f"127.0.0.1:{port}", status=False), log=dict(format="json"),
                include=["include.yaml"], plugins=[
                    dict(type="tcp_server", args=dict(entry="main", listen="127.0.0.1:0")),
                    dict(type="tcp_server", tag="dot", args=dict(entry="main",
                         listen="127.0.0.1:0", cert=str(cert), key=str(key))),
                    dict(type="udp_server", args=dict(entry="main", listen="127.0.0.1:0"))])))

            def run(binary, sig, explicit):
                args = [binary, "start", "-d", root, "--cpu=2"]
                if explicit:
                    args += ["-c", "config.yaml"]
                with tempfile.TemporaryFile() as log:
                    with subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT, env=ENV) as proc:
                        try:
                            end = time.monotonic() + 5
                            while True:
                                output = os.pread(log.fileno(), 65536, 0)
                                self.assertIsNone(proc.poll(), output)
                                self.assertLess(time.monotonic(), end, output)
                                if b"starting api http server" in output:
                                    try:
                                        with socket.create_connection(("127.0.0.1", port), timeout=1):
                                            break
                                    except ConnectionRefusedError:
                                        pass
                                time.sleep(.01)
                            if binary == GO:
                                wait_go_shutdown_handler(port)
                            proc.send_signal(sig)
                            self.assertEqual(proc.wait(timeout=5), 0)
                        finally:
                            if proc.poll() is None:
                                proc.kill()
                    lines = os.pread(log.fileno(), 65536, 0).splitlines()
                if binary == RUST:
                    self.assertIn(b"native UDP/TCP", lines.pop(0))
                events = [json.loads(line) for line in lines]
                closing = []
                ordered = []
                for event in events:
                    del event["ts"]
                    if event["msg"].endswith(" server started"):
                        self.assertRegex(event["addr"], r"^127\.0\.0\.1:[1-9][0-9]*$")
                        del event["addr"]
                    if event["msg"] == "closing plugin":
                        closing.append(event)
                    else:
                        ordered.append(event)
                self.assertEqual([e["tls"] for e in events if e["msg"] == "tcp server started"],
                                 [False, True])
                self.assertEqual([e["signal"] for e in events if e["msg"] == "signal received"],
                                 ["terminated" if sig == signal.SIGTERM else "interrupt"])
                self.assertEqual(events[-1]["msg"], "all plugins were closed")
                self.assertEqual(len(closing), 5)
                return ordered, sorted(closing, key=lambda e: e["tag"])
            for sig, explicit in ((signal.SIGINT, False), (signal.SIGTERM, True)):
                if explicit:
                    # Load config.yaml by name, then discover config.json
                    # from a nested empty include. Compare resolved log paths.
                    (root / "child.yaml").rename(root / "config.json")
                    (root / "include.yaml").write_text("include: [null]\n")
                with self.subTest(sig=sig):
                    self.assertEqual(run(GO, sig, explicit), run(RUST, sig, explicit))

    def test_log_limits(self):
        counts = [2**63 - 1, 2**63, 2**64 - 1, str(2**63 - 1), str(2**63), str(2**64 - 1)]
        logs = [dict(level=text) for text in ("warning", "Warnİng", "İNFO", "unknown")]
        for section, key in [("rotation", "max_backups"), ("sampling", "initial"), ("sampling", "thereafter")]:
            logs.extend({section: {key: n}} for n in counts)
        logs.extend(dict(buffer=dict(flush_interval=text)) for text in [
            ".9999999999999999999ms", ".0000000009999999999999999999s",
            "999999.99999999999999999999ns", "9223372036854775807.999999999999999999ns",
            "9223372036854775808ns9223372036854775808ns", "9223372036854775808ns1ns",
            "2562047h47m16.854775807s", "2562047h47m16.854775808s",
        ])
        with tempfile.TemporaryDirectory() as folder:
            for ext in ["json", "yaml"]:
                path = Path(folder) / f"config.{ext}"
                for options in logs:
                    with self.subTest(options=options, ext=ext):
                        path.write_text(json.dumps({"log": options}))
                        results = [subprocess.run([exe, "config", "check", "-c", path], cwd=folder,
                                   env=ENV, capture_output=True, timeout=5).returncode for exe in (GO, RUST)]
                        self.assertIn(results[0], (0, 1))
                        self.assertEqual(*results)

    def test_log_paths(self):
        paths = [
            "", "stdout", "%73tderr", "file:", "file:relative", "FiLE:/example", "file://localhost",
            "file:///tmp/example", "FILE://localhost/example", "file://remote/example",
            "file://localhost:80/name", "file://LOCALHOST/name", "file://user@localhost/name",
            "file:////tmp/test", "relative name", "relative?", "relative#", "relative?#",
            "file:/name?", "file:/name#", "file:/name?#", "file:///name?query",
            "file:/name#fragment", "name??", "name##", "name#?", "name?x", "name#x",
            "name%20with%20spaces", "non-utf8%ff", "local%00", "bad%", "bad%g1", "a%2fb",
            "test\tname", "test\nname", "test\x7fname", "test%09name", "/tmp/a?#",
            "./a:b", "123:log", ":log", "custom:out", "custom+test:events", "custom://example/log",
            "custom://example:bad/log", "custom://[::1]/log", "custom://bad host/log",
            "other://example%20/log", "other://example%41/log", "other://example%25/log",
            "other://[::1%25]/log", "other://[::1%25zone]/log", "other://[::1%25z%00]/log",
            "other://[::1%25z%ff]/log", "other://[::1%25z[]/log",
            "other://[::1%25中文]/log", "other://[::1%25z%5B]/log",
            "other://bad]/log", "other://abc</log", 'other://a"b/log',
            "http://localhost:10:10/log", "http://foo:1,bar:2/log", "other://foo:1,bar:2/log",
            "other:/bad%", "other:opaque%", "custom://host/log?x=1", "custom:log#fragment",
        ]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            for opts in ({}, {"rotation": {"enabled": True}}, {"buffer": {"enabled": True}}):
                for name in paths:
                    with self.subTest(name=name, options=opts):
                        path.write_text(json.dumps({"log": dict(file=name, **opts)}))
                        results = [subprocess.run([exe, "config", "check", "-c", path], cwd=folder,
                                   env=ENV, capture_output=True, timeout=5).returncode for exe in (GO, RUST)]
                        self.assertIn(results[0], (0, 1))
                        self.assertEqual(*results)
            # No unregistered sink or NUL filename may be silently opened.
            for name in ("custom:events", "custom://example/log", "local%00"):
                path.write_text(json.dumps({"log": {"file": name}}))
                for exe in (GO, RUST):
                    with self.subTest(name=name, exe=exe):
                        result = subprocess.run([exe, "start", "-c", path], cwd=folder, env=ENV,
                                                capture_output=True, timeout=5)
                        self.assertNotEqual(result.returncode, 0)
            self.assertEqual(list(Path(folder).iterdir()), [path])

    def test_log_local_url_output(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for i, exe in enumerate((GO, RUST)):
                for rotate in (False, True):
                    for name, raw in [("space%20name", b"space name"), ("literal%23%3f", b"literal#?"),
                                      ("name%ff", b"name\xff")]:
                        with self.subTest(exe=exe, rotation=rotate, name=name):
                            prefix = f"test-{i}-{rotate}-"
                            path = root / (prefix + os.fsdecode(raw))
                            url = f"FiLe://localhost{root}/{prefix}{name}?#"
                            result = resolve(exe, [sequence("main", "query_summary ok", "black_hole 192.0.2.42")],
                                             [("local.test", 1)], log=path, settings={"log": {
                                                 "format": "json", "file": url, "rotation": {"enabled": rotate}}})
                            self.assertEqual(result[0][-1][-1], socket.inet_aton("192.0.2.42"))
                            self.assertTrue(any(json.loads(row)["msg"] == "ok" for row in path.read_bytes().splitlines()))

    def test_log_encodings(self):
        with tempfile.TemporaryDirectory() as folder, socket.socket(type=socket.SOCK_DGRAM) as up:
            up.bind(("127.0.0.1", 0))
            plugins = [
                dict(type="forward", tag="resolver", args=dict(timeout_ms=90, upstreams=[
                    dict(addr="127.0.0.1:%d" % up.getsockname()[1], tag="primary")])),
                sequence("main", "query_summary completed", "query_trace",
                         dict(matches="qtype 28", exec="reject 3"), "$resolver"),
            ]
            def run(binary, opts, zone):
                log = Path(folder) / f"{case}-{'go' if binary == GO else 'rust'}.log"
                results = resolve(binary, plugins, [("LoCaL.test",28), ("timeout.test",1)],
                                  env=dict(ENV, TZ=zone), log=log, log_options=opts)
                self.assertEqual([r[0] & 15 for r in results], [3, 2])
                lines = []
                for line in log.read_text().splitlines():
                    if "uqid" not in line:
                        continue
                    if line.startswith("{"):
                        record = json.loads(line)
                        record["ts"] = 0
                        if "elapsed" in record:
                            self.assertGreaterEqual(record["elapsed"], 0)
                            record["elapsed"] = 0
                        lines.append(list(record.items()))
                    else:
                        if "\t" in line:
                            timestamp, tail = line.split("\t", 1)
                            suffix = {"UTC": "Z", "Asia/Shanghai": "+0800", "ABC-5:30": "Z",
                                      "Asia/Calcutta": "+0530"}[zone]
                            self.assertTrue(timestamp.endswith(suffix), timestamp)
                        else:
                            tail = line.split(" ", 2)[2]
                        lines.append(re.sub(r'(elapsed(?:=|": "))\d+(?:\.\d+)?(?:ns|µs|ms|s)',
                                            r'\1<time>', tail))
                self.assertGreaterEqual(len(lines), 9)
                return lines
            cases = [({}, "UTC"), (dict(format="pretty"), "UTC"), (dict(production=False), "UTC"),
                     (dict(format="console"), "Asia/Shanghai"), (dict(production=True), "UTC"),
                     (dict(format="console"), "ABC-5:30"), (dict(format="console"), "Asia/Calcutta")]
            for case, (opts, zone) in enumerate(cases):
                with self.subTest(opts=opts, zone=zone):
                    self.assertEqual(run(GO, opts, zone), run(RUST, opts, zone))

    def test_query_trace_summary_debug(self):
        with tempfile.TemporaryDirectory() as folder:
            def run(binary):
                log = Path(folder) / ("go.log" if binary == GO else "rust.log")
                plugins = [
                    dict(type="cache", tag="store", args=dict(size=1024)),
                    sequence("local", "black_hole 192.0.2.9"),
                    sequence("backup", "reject 3"),
                    dict(type="fallback", tag="pick", args=dict(primary="local", secondary="backup")),
                    sequence("main", "query_summary completed", "query_trace",
                             dict(matches=["qtype 1", "qname secret.test"], exec="reject 4"),
                             "$\tstore ignored", dict(matches="has_resp", exec="accept"), "$pick", "debug_print"),
                ]
                resolve(binary, plugins, [("LoCaL.test", 1)] * 2, log=log)
                logs = [json.loads(line) for line in log.read_text().splitlines()]
                events = [v for v in logs if "uqid" in v]
                self.assertNotIn("secret.test", json.dumps(events))
                self.assertNotIn("192.0.2.9", json.dumps([v for v in events if v["msg"].startswith("trace ")]))
                self.assertEqual(len(set(v["uqid"] for v in events)), 2)
                self.assertEqual([v["result"] for v in events if v["msg"] == "trace cache"], ["miss", "hit"])
                self.assertEqual([v["result"] for v in events if v["msg"] == "trace fallback"], ["start", "selected"])
                self.assertEqual(len([v for v in events if v["msg"] == "completed"]), 2)
                for event in events:
                    self.assertEqual(event.pop("qname"), "LoCaL.test.")
                    self.assertEqual(event.pop("client"), "127.0.0.1")
                    event.pop("ts", None)
                    event.pop("uqid")
                    if "elapsed" in event:
                        self.assertGreaterEqual(event.pop("elapsed"), 0)
                    for key in ("query", "response"):
                        if key in event:
                            self.assertIn("LoCaL.test", event[key])
                            event[key] = "<DNS>"
                return events
            self.maxDiff = 3000
            self.assertEqual(run(RUST), run(GO))

    def test_debug_print_record_formats(self):
        name = b"\x04test\0"
        def param(key, data):
            return struct.pack("!HH", key, len(data)) + data
        binding = (b"\0\x01\0" + param(0, b"\0\x01\0\x03") + param(1, b"\x02h2\x02h3")
                   + param(2, b"") + param(3, b"\x01\xbb") + param(4, bytes.fromhex("c0000201c0000202"))
                   + param(5, b"test") + param(6, socket.inet_pton(socket.AF_INET6, "2001:db8::1"))
                   + param(7, b"/dns-query{?dns}") + param(8, b"") + param(65001, b'a;" \\'))
        cases = {
            2: name, 6: name + name + struct.pack("!5I", 1, 2, 3, 4, 5), 12: name,
            10: b"", 20: b"\x041234", 42: b"",
            13: b"\x03x86\x05Linux", 16: b"\x03abc\x03def", 17: name + name,
            28: bytes.fromhex("00000000000000000000ffffc0000201"),
            33: struct.pack("!3H", 2, 3, 4) + name, 35: struct.pack("!HH", 1, 2) + b"\x01a\x03sip\0" + name,
            39: name, 43: bytes.fromhex("12340802") + bytes(range(32)),
            44: bytes.fromhex("0102") + bytes(range(32)), 52: bytes.fromhex("030101") + bytes(range(32)),
            64: binding, 65: b"\0\x01" + name + param(1, b"\x04a,b\\"),
            99: b'\x03a"c\x03d\x01f', 108: bytes.fromhex("00112233cdef"), 109: bytes.fromhex("001122334455cdef"),
            256: b"\0\x01\0\x02" + br'https://host/\097\.\999\z' + b"\\", 257: b"\x00\x05issueexample.com",
            65222: b"\x12\x34\xab\xef", 65223: b"",
            **{kind: bytes.fromhex("12340802") + bytes(range(32)) for kind in (59, 32768, 32769)},
        }
        self.compare_debug_print_records(list(cases.items()))

    def test_debug_print_null_bytes(self):
        # A NULL record contains raw octets. An invalid sequence must not
        # swallow a following record, or inject another line in the log.
        values = [bytes(range(i, i+32)) for i in range(0, 256, 32)]
        values += [b'abc"\\\r\n\0', "é汉�\u2028\u2029\u0085".encode(),
                   b"\xc0\x80\xf0\x9f", b"\xe4\xb8\x80\xff\xfe", b""]
        with tempfile.TemporaryDirectory() as folder, socket.socket(type=socket.SOCK_DGRAM) as up:
            up.bind(("127.0.0.1", 0))
            up.settimeout(2)
            plugins = [sequence("main", f"forward 127.0.0.1:{up.getsockname()[1]}", "debug_print packet")]
            def exchange(client, addr):
                question = b"\x04test\0\0\x0a\0\x01"
                for i, data in enumerate(values):
                    client.sendto(struct.pack("!6H", i, 256, 1, 0, 0, 0)+question, addr)
                    req, peer = up.recvfrom(4096)
                    def rr(body):
                        return struct.pack("!HHHIH", 0xc00c, 10, 1, 12, len(body))+body
                    records = rr(data)+rr(b"tail")
                    up.sendto(req[:2]+struct.pack("!5H", 0x8180, 1, 2, 0, 0)+question+records, peer)
                    packet = client.recv(4096)
                    header = struct.pack("!6H", i, 0x8180, 1, 2, 0, 0)+question
                    self.assertEqual(packet[:len(header)], header)
                    pos = len(header)
                    for body in [data, b"tail"]:
                        labels, pos = self.read_wire_name(packet, pos)
                        self.assertEqual(labels, [b"test"])
                        expected = struct.pack("!HHIH", 10, 1, 12, len(body))+body
                        self.assertEqual(packet[pos:pos+len(expected)], expected)
                        pos += len(expected)
                    self.assertEqual(pos, len(packet))
            def run(binary, fmt):
                log = Path(folder) / f"{fmt}-{'go' if binary == GO else 'rust'}.log"
                resolve(binary, plugins, [], log=log, exchange=exchange, log_options=dict(format=fmt))
                marker = {"pretty": " response=", "console": '"response": ', "json": '"response":'}[fmt]
                lines = [line for line in log.read_bytes().decode().split("\n") if marker in line]
                self.assertEqual(len(lines), len(values))
                for line in lines:
                    self.assertIn("tail", line)
                    if fmt != "pretty":
                        json.loads(line[line.index("{"):])
                return [line.split(marker, 1)[1] for line in lines]
            for fmt in ["json", "console", "pretty"]:
                with self.subTest(fmt=fmt):
                    self.assertEqual(run(GO, fmt), run(RUST, fmt))

    def test_debug_print_octets(self):
        # Include every octet in a DNS label and in character strings.
        values = [b"plain", b'a.b"c,d\\e( )@;$', b'\0\x01\r\n\x1f\x7f\x80\xff',
                  br"\097\.\\", b"\xc3\xa9"] + [bytes(range(i, i+32)) for i in range(0, 256, 32)]
        cases = []
        for value in values:
            text = bytes([len(value)]) + value
            name = text + b"\x02ex\0"
            cases.extend((kind, name) for kind in [2, 3, 4, 5, 7, 8, 9, 12, 39])
            cases.extend([
                (14, name*2), (17, name*2), (6, name*2 + struct.pack("!5I", 1, 2, 3, 4, 5)),
                (15, b"\0\x01" + name), (13, text*2), (16, text),
                (35, b"\0\x01\0\x02\x01a" + text*2 + name),
                (257, b"\0\x05issue" + value), (64, b"\0\x01" + name),
                (33, b"\0\x01\0\x02\0\x03" + name), (47, name + b"\0\x01\x40"),
            ])
        self.compare_debug_print_records(cases)

    def compare_debug_print_records(self, cases, check_body=False):
        name = b"\x04test\0"
        with tempfile.TemporaryDirectory() as folder, socket.socket(type=socket.SOCK_DGRAM) as upstream:
            upstream.bind(("127.0.0.1", 0))
            upstream.settimeout(2)
            plugins = [sequence("main", f"forward 127.0.0.1:{upstream.getsockname()[1]}", "debug_print packet")]
            def exchange(client, addr):
                for i, (kind, rdata) in enumerate(cases):
                    question = name + struct.pack("!HH", kind, 1)
                    client.sendto(struct.pack("!6H", 10+i, 256, 1, 0, 0, 0) + question, addr)
                    packet, peer = upstream.recvfrom(4096)
                    reply = packet[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + question
                    upstream.sendto(reply + struct.pack("!HHHIH", 0xc00c, kind, 1, 12, len(rdata)) + rdata, peer)
                    response = client.recv(4096)
                    self.assertEqual(response[:8], struct.pack("!4H", 10+i, 0x8180, 1, 1), kind)
                    if check_body:
                        self.assertTrue(response.endswith(struct.pack("!H",len(rdata)) + rdata), (kind,rdata))
            def run(binary):
                log = Path(folder) / ("go.log" if binary == GO else "rust.log")
                resolve(binary, plugins, [], log=log, exchange=exchange)
                events = [json.loads(line) for line in log.read_text().splitlines()]
                texts = [v.get("response", v.get("query")) for v in events if v["msg"] == "packet"]
                self.assertEqual(len(texts), 2 * len(cases))
                return texts
            expected, actual = run(GO), run(RUST)
            for i, (kind, rdata) in enumerate(cases):
                with self.subTest(kind=kind, rdata=rdata):
                    self.assertIn(";; ANSWER SECTION:", expected[i*2+1])
                    self.assertEqual(actual[i*2:i*2+2], expected[i*2:i*2+2])

    def test_x25_token_boundaries(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "x25.json"
            for n in (1, 255, 256, 1026):
                for suffix, ok in [('"b"', False), (r'\"b\"', True), (r'\034', True),
                                   (r'\\"b"', False), (r'\\\"b\"', True), ('\\', True),
                                   (r'\ ', True), (r'\(', True), (' x', False), ('""', False)]:
                    rule = "test. 120 IN X25 " + "x"*n + suffix
                    path.write_text(json.dumps(dict(plugins=[dict(type="arbitrary", args=dict(rules=[rule]))])))
                    for binary in (GO, RUST):
                        with self.subTest(binary=binary, n=n, suffix=suffix):
                            proc = subprocess.run([binary, "config", "check", "-c", path], env=ENV,
                                                  capture_output=True, timeout=5)
                            self.assertEqual(proc.returncode, 0 if ok else 1)

    def test_x25_packing_limits(self):
        # DNS character strings have a one-octet length, but Go budgets
        # local X25 records using the source text before unescaping.
        values = {"good": ["x"*255], "bad1": ["x"*256], "edge": ["x"*477],
                  "over": ["x"*478], "huge": ["x"*1026], "wide": [r"\097"*255],
                  "escp": [r"\097"*256], "pair": ["ok", "x"*478, "end"], "tail": ["a\\"]}
        rules = [f"{name}. 120 IN X25 {value}" for name, fields in values.items() for value in fields]
        values["orig"] = values["pair"]
        opt = bytes.fromhex("00002904b0000000000000")
        for binary in (GO, RUST):
            with self.subTest(binary=binary), tempfile.TemporaryDirectory() as folder:
                log = Path(folder) / "x25.log"
                with socket.socket() as probe:
                    probe.bind(("127.0.0.1", 0))
                    port = probe.getsockname()[1]
                plugins = [dict(tag="zone", type="arbitrary", args=dict(rules=rules)),
                           dict(tag="alias", type="redirect", args=dict(rules=["orig pair"])),
                           sequence("child", "$alias", "$zone"),
                           sequence("main", "cache 1024", dict(matches="has_resp", exec="debug_print hit"),
                                    dict(matches="!has_resp", exec="$child"), "debug_print packet"),
                           dict(type="tcp_server", args=dict(listen=f"127.0.0.1:{port}", entry="main"))]
                seen, hits, failed = [], [], []

                def request(name, extra=b""):
                    if name in seen:
                        hits.append(name)
                    seen.append(name)
                    q = b"\x04" + name.encode() + b"\0\0\x13\0\x01"
                    return struct.pack("!6H", len(seen), 256, 1, 0, 0, bool(extra)) + q + extra

                def check(r, name, extra, truncated, body):
                    alias = name == "orig"
                    count = int(alias) + int(body is not None)
                    flags = 0x8380 if truncated else 0x8180
                    self.assertEqual(r[:12], struct.pack("!6H", len(seen), flags, 1, count, 0, bool(extra)))
                    self.assertEqual(r[12:22], b"\x04" + name.encode() + b"\0\0\x13\0\x01")
                    pos = 22
                    for i in range(count):
                        cname = alias and i == 0
                        owner, pos = self.read_wire_name(r, pos)
                        self.assertEqual(owner, [b"pair" if alias and not cname else name.encode()])
                        kind, cls, ttl, n = struct.unpack_from("!HHIH", r, pos)
                        self.assertEqual((kind, cls), (5 if cname else 19, 1))
                        self.assertTrue(0 < ttl <= 120)
                        pos += 10
                        if cname:
                            self.assertEqual(self.read_wire_name(r, pos), ([b"pair"], pos+n))
                        else:
                            self.assertEqual(r[pos:pos+n], bytes([len(body)]) + body)
                        pos += n
                    self.assertEqual(r[pos:], extra)

                def exchange(client, addr):
                    for name, extra, truncated, body in [
                            ("tail", b"", False, b"a"), ("good", b"", False, b"x"*255), ("wide", b"", True, None),
                            ("wide", opt, False, b"a"*255), ("escp", b"", True, None),
                            ("over", b"", True, None), ("huge", b"", True, None),
                            ("pair", b"", True, b"ok"), ("orig", b"", True, b"ok"),
                            ("orig", b"", True, b"ok")]:
                        client.sendto(request(name, extra), addr)
                        check(client.recv(4096), name, extra, truncated, body)
                    # A retained oversized value fails packing. Confirm the
                    # query reached debug_print below, even on a cache hit.
                    # Exercise the one-second alias before the other waits.
                    for name, extra in [("orig", opt), ("bad1", b""), ("edge", b""),
                                        ("over", opt), ("escp", opt)]:
                        client.sendto(request(name, extra), addr)
                        failed.append(len(seen) - 1)
                        self.assertFalse(select.select([client], [], [], .2)[0], (name, binary))
                    for name in ("over", "wide"):
                        with socket.create_connection(("127.0.0.1", port), timeout=2) as tcp:
                            packet = request(name)
                            tcp.sendall(struct.pack("!H", len(packet)) + packet)
                            with tcp.makefile("rb") as stream:
                                prefix = stream.read(2)
                                if name == "over":
                                    failed.append(len(seen) - 1)
                                    self.assertEqual(prefix, b"")
                                else:
                                    self.assertEqual(len(prefix), 2)
                                    check(stream.read(int.from_bytes(prefix, "big")), name, b"", False, b"a"*255)
                resolve(binary, plugins, [], log=log, exchange=exchange)
                events = [json.loads(line) for line in log.read_text().splitlines()]
                for msg, expected in [("packet", seen), ("hit", hits)]:
                    logged = [e for e in events if e["msg"] == msg and "response" in e]
                    self.assertEqual([e["qname"] for e in logged], [name+"." for name in expected])
                    for event, name in zip(logged, expected, strict=True):
                        fields = [line.split("\t")[-1] for line in event["response"].splitlines()
                                  if "\tX25\t" in line]
                        self.assertEqual(fields, values[name])

                # The transport error must retain the ID of the query
                # already seen by debug_print, including on an alias hit.
                packets = [e for e in events if e["msg"] == "packet" and "response" in e]
                errors = [e for e in events if e["msg"] == "internal err: failed to pack resp msg"]
                self.assertEqual([e["uqid"] for e in errors], [packets[i]["uqid"] for i in failed])
                for e in errors:
                    self.assertEqual((e["level"], e["rcode"], e["error"]),
                                     ("error", 0, "dns: string exceeded 255 bytes in txt"))

    def test_large_joined_string_config(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "pairs.json"
            for label in ("HINFO", "ISDN"):
                for fields in ('"a" "' + "x"*70000 + '"', '""'*65536):
                    rule = f"test. 120 IN {label} {fields}"
                    path.write_text(json.dumps(dict(plugins=[dict(type="arbitrary", args=dict(rules=[rule]))])))
                    for binary in (GO, RUST):
                        with self.subTest(binary=binary, label=label, size=len(fields)):
                            result = subprocess.run([binary, "config", "check", "-c", path], env=ENV,
                                                    capture_output=True, timeout=10)
                            self.assertEqual(result.returncode, 0, result.stderr[:200])

    def test_joined_string_limits(self):
        # The source spelling of the first field costs four bytes. Go
        # inserts a space after every 255 decoded octets in a long token.
        for label, kind in [("HINFO", 13), ("ISDN", 20)]:
            cases = {
                "good": ("x"*255, "x"*255),
                "edge": ("x"*471, "x"*255 + " " + "x"*216),
                "over": ("x"*472, "x"*255 + " " + "x"*217),
                "wide": (r"\097"*256, "a"*255 + " a"),
                "huge": (r"\097"*257, "a"*255 + " aa"),
                "join": ('x'*128 + '" "' + 'y'*127, "x"*128 + " " + "y"*127),
                "tail": ('x'*255 + r'" "\034\128', "x"*255 + r' \"\128'),
            }
            rules = [f'{name}. 120 IN {label} "\\097" "{text}"' for name, (text, _) in cases.items()]
            cases["pair"] = cases["over"]
            cases["orig"] = cases["join"]
            rules.extend([f'pair. 120 IN {label} "q" "r"',
                          f'pair. 120 IN {label} "\\097" "' + "x"*472 + '"'])
            opt = bytes.fromhex("00002904b0000000000000")
            plugins = [dict(tag="zone", type="arbitrary", args=dict(rules=rules)),
                       dict(tag="alias", type="redirect", args=dict(rules=["orig join"])),
                       sequence("child", "$alias", "$zone"),
                       sequence("main", "cache 1024", dict(matches="has_resp", exec="debug_print hit"),
                                dict(matches="!has_resp", exec="$child"), "debug_print packet")]
            for binary in (GO, RUST):
                with self.subTest(binary=binary, label=label), tempfile.TemporaryDirectory() as folder:
                    log = Path(folder) / "pairs.log"
                    seen, failed = [], []
                    def exchange(client, addr):
                        for name in cases:
                            for extra in (b"", opt):
                                seen.append(name)
                                q = b"\x04" + name.encode() + b"\0" + struct.pack("!HH", kind, 1)
                                client.sendto(struct.pack("!6H", len(seen), 256, 1, 0, 0, bool(extra)) + q + extra, addr)
                                if name != "good" and (extra or name in ("edge", "join", "tail", "orig")):
                                    failed.append(len(seen)-1)
                                    self.assertFalse(select.select([client], [], [], .15)[0], name)
                                    continue
                                r = client.recv(4096)
                                keep = name in ("good", "pair")
                                flags = 0x8180 if name == "good" else 0x8380
                                self.assertEqual(r[:22], struct.pack("!6H", len(seen), flags, 1, keep, 0, bool(extra)) + q)
                                pos = 22
                                if keep:
                                    owner, pos = self.read_wire_name(r, pos)
                                    self.assertEqual(owner, [name.encode()])
                                    body = b"\x01q\x01r" if name == "pair" else b"\x01a\xff" + b"x"*255
                                    rrtype, cls, ttl, length = struct.unpack_from("!HHIH", r, pos)
                                    self.assertEqual((rrtype, cls, length), (kind, 1, len(body)))
                                    self.assertTrue(0 < ttl <= 120)
                                    self.assertEqual(r[pos+10:pos+10+length], body)
                                    pos += 10 + length
                                self.assertEqual(r[pos:], extra)
                    resolve(binary, plugins, [], log=log, exchange=exchange)
                    events = [json.loads(line) for line in log.read_text().splitlines()]
                    for msg, queries in [("packet", seen), ("hit", list(cases))]:
                        logged = [e for e in events if e["msg"] == msg and "response" in e]
                        for event, name in zip(logged, queries, strict=True):
                            self.assertEqual(event["qname"], name+".")
                            if name == "orig":
                                self.assertIn("\tCNAME\tjoin.", event["response"])
                            fields = [s.split("\t")[-1] for s in event["response"].splitlines() if f"\t{label}\t" in s]
                            expected = ['"q" "r"'] if name == "pair" else []
                            self.assertEqual(fields, expected + ['"a" "' + cases[name][1] + '"'])
                    errors = [e for e in events if e["msg"] == "internal err: failed to pack resp msg"]
                    self.assertEqual([e["qname"] for e in errors], [seen[i]+"." for i in failed])
                    for e in errors:
                        reason = "buffer size too small" if e["qname"] == "huge." else "string exceeded 255 bytes in txt"
                        self.assertEqual(e["error"], "dns: " + reason)

    def test_x25_cache_export(self):
        for n in (255, 256, 478, 1025, 1026):
            plugins = [dict(type="arbitrary", tag="zone", args=dict(rules=["test. 120 IN X25 " + "x"*n])),
                       dict(type="cache", tag="store", args=dict(size=1024)),
                       sequence("main", "$store", dict(matches="has_resp", exec="accept"), "$zone")]
            def check(client, addr):
                q = b"\x04test\0\0\x13\0\1"
                client.sendto(struct.pack("!6H", 2, 256, 1, 0, 0, 0) + q, addr)
                if n == 256:
                    self.assertFalse(select.select([client], [], [], .2)[0])
                else:
                    r = client.recv(4096)
                    self.assertEqual(r[:22], struct.pack("!6H", 2, 0x8180 if n == 255 else 0x8380,
                                                        1, n == 255, 0, 0) + q)
            def export(port):
                conn = HTTPConnection("127.0.0.1", port, timeout=3)
                try:
                    conn.request("GET", "/plugins/store/dump")
                    r = conn.getresponse()
                    data = r.read()
                    if n == 255:
                        self.assertEqual(r.status, 200)
                        self.assertEqual(r.getheader("Content-Type"), "application/octet-stream")
                        self.assertIn(b"\xff" + b"x"*255, gzip.decompress(data))
                    else:
                        self.assertEqual(r.status, 500)
                        self.assertEqual(r.getheader("Content-Type"), "text/plain; charset=utf-8")
                        self.assertEqual(r.getheader("X-Content-Type-Options"), "nosniff")
                        reason = b"buffer size too small" if n > 1025 else b"string exceeded 255 bytes in txt"
                        self.assertEqual(data, b"failed to pack msg, dns: " + reason + b"\n")
                finally:
                    conn.close()
            for binary in (GO, RUST):
                with self.subTest(binary=binary, length=n):
                    resolve(binary, plugins, [], exchange=check, after=export)

    def test_response_pack_error_logs(self):
        zone = dict(tag="zone", type="arbitrary", args=dict(rules=[
            "test. 120 IN X25 " + "x"*256, "huge. 120 IN X25 " + "x"*1026]))
        opt = bytes.fromhex("00002904b0000000000000")
        for reject in (False, True):
            action = "reject 4095" if reject else "$zone"
            plugins = [zone, sequence("main", "cache 1024", dict(matches="has_resp", exec="accept"), action)]
            def check(client, addr):
                for i, (name, extra) in enumerate([(b"test", b""), (b"test", b""), (b"huge", opt)]):
                    q = b"\x04" + name + b"\0\0\x13\0\x01"
                    client.sendto(struct.pack("!6H", i, 256, 1, 0, 0, bool(extra)) + q + extra, addr)
                    if reject and extra:
                        self.assertEqual(client.recv(512), struct.pack("!6H", i, 0x818f, 1, 0, 0, 1) + q
                                         + bytes.fromhex("00002904b0ff0000000000"))
                    else:
                        self.assertFalse(select.select([client], [], [], .15)[0])
            for binary in (GO, RUST):
                with self.subTest(binary=binary, reject=reject), tempfile.TemporaryDirectory() as folder:
                    log = Path(folder) / "packing.log"
                    resolve(binary, plugins, [], exchange=check, log=log)
                    events = [json.loads(line) for line in log.read_text().splitlines()]
                    errors = [e for e in events if e["msg"] == "internal err: failed to pack resp msg"]
                    expected = (["dns: bad extended rcode"]*2 if reject else
                                ["dns: string exceeded 255 bytes in txt"]*2 + ["dns: buffer size too small"])
                    self.assertEqual([e["error"] for e in errors], expected)
                    self.assertEqual(len({e["uqid"] for e in errors}), len(expected))
                    for i, e in enumerate(errors):
                        self.assertEqual((e["level"], e["logger"], e["qclass"], e["qtype"], e["client"]),
                                         ("error", "anonymouse_udp_server_3", 1, 19, "127.0.0.1"))
                        self.assertEqual(e["qname"], "huge." if i == 2 else "test.")
                        self.assertEqual(e["rcode"], 4095 if reject else 0)
                        self.assertGreaterEqual(e["elapsed"], 0)

    def test_x25_text_and_wire_escapes(self):
        raw = [b"\x01" + bytes([ch]) for ch in (34, 92)]
        cases = [(19, item) for item in raw]
        for item in raw:
            cases.extend([(27, item), (27, b"\0" + item + b"\0"), (27, b"\0\0" + item)])
        self.compare_debug_print_records(cases)

        # A local textual address retains its original spelling, but
        # generic data in the same RRset uses the wire decoder's escaping.
        rules = [r'a\097', r'a\"b', r'a\\b', r'\034', r'\032', r'x\ y', '中', r'\;z',
                 r'\# 2 0122', r'\# 2 015c']
        plugins = [dict(tag="zone", type="arbitrary", args=dict(
                       rules=[f"dst.test. 120 IN X25 {rule}" for rule in rules])),
                   dict(tag="alias", type="redirect", args=dict(rules=["src.test dst.test"])),
                   sequence("child", "$alias", "$zone"),
                   sequence("main", "cache 1024", dict(matches="has_resp", exec="debug_print hit"),
                            dict(matches="!has_resp", exec="$child"), "debug_print packet")]
        for binary in (GO, RUST):
            with self.subTest(binary=binary), tempfile.TemporaryDirectory() as folder:
                log = Path(folder) / "x25.log"
                resolve(binary, plugins, [("src.test", 19)]*2, log=log)
                events = [json.loads(s) for s in log.read_text().splitlines()]
                self.assertEqual(sum(e["msg"] == "hit" and "response" in e for e in events), 1)
                answers = [e["response"] for e in events if e["msg"] == "packet" and "response" in e]
                self.assertEqual(len(answers), 2)
                for answer in answers:
                    self.assertIn("\tCNAME\tdst.test.", answer)
                    values = [line.split("\t")[-1] for line in answer.splitlines() if "\tX25\t" in line]
                    self.assertEqual(values, rules[:-2] + [r'\"', r'\\'])

    def test_short_answer_debug_print(self):
        samples = json.loads((Path(__file__).parent / "testdata" / "zone.json").read_text())
        cases = [(int(k), b"") for k in samples if k not in ("24", "46")]
        cases += [(k, b"\0\x05") for k in (15, 18, 21, 26, 36, 64, 65, 107)]
        cases += [(k, b"\x01X") for k in (13, 20, 27)]
        cases += [(27, b"\x01x\x01y"), (256, b"\0\1"), (257, b"\x80")]
        cases += [(33, b"\0\1\0\2\0\3"[:n]) for n in (2, 4, 6)]
        cases += [(35, b"\0\1\0\2\x01x\x02yz\0"[:n]) for n in (2, 4, 6, 9, 10)]
        self.compare_debug_print_records(cases)

    def test_uri_mixed_sources(self):
        rules = [r'dst.test. 60 IN URI 1 2 "a\\b"',
                 r'dst.test. 60 IN TYPE256 \# 8 000100025c303937']
        for writer, reader in [(GO, GO), (RUST, GO), (GO, RUST), (RUST, RUST)]:
            with self.subTest(writer=writer, reader=reader), tempfile.TemporaryDirectory() as folder:
                path = str(Path(folder) / "mixed.dump")
                def plugins(last):
                    return [dict(type="cache", tag="store", args=dict(dump_file=path)),
                            dict(type="arbitrary", tag="zone", args=dict(rules=rules)),
                            dict(type="redirect", tag="alias", args=dict(rules=["src.test dst.test"])),
                            sequence("main", "$alias", "$store", dict(matches="has_resp", exec="accept"), last)]
                def check(client, addr, restored):
                    for host in (b"dst", b"src", b"dst"):
                        question = b"\x03" + host + b"\x04test\0\x01\0\0\x01"
                        packet = struct.pack("!6H", 9, 256, 1, 0, 0, 0) + question
                        client.sendto(packet, addr)
                        reply = client.recv(4096)
                        header = struct.pack("!6H", 9, 0x8180, 1, 2 + (host == b"src"), 0, 0)
                        self.assertTrue(reply.startswith(header + question), reply)
                        for raw in (b"ab" if restored else br"a\b", b"a"):
                            data = b"\0\x01\0\x02" + raw
                            self.assertIn(struct.pack("!H", len(data)) + data, reply)
                resolve(writer, plugins("$zone"), [], exchange=lambda c,a: check(c,a,False), dump_path=path)
                resolve(reader, plugins("reject 5"), [], exchange=lambda c,a: check(c,a,True))

    def test_uri_caa_packing_limit(self):
        # The source is checked before decoding and only after UDP truncation.
        opt = bytes.fromhex("00002904b0000000000000")
        for kind, prefix in [(256, b"\0\1\0\2"), (257, b"\0\5issue")]:
            for n, suffix in [(1025, b"abc"), (1026, b"abc"), (1026, br"\097")]:
                body = prefix + b"x"*(n-len(suffix)) + suffix
                for binary in (GO, RUST):
                    with self.subTest(binary=binary, kind=kind, n=n, suffix=suffix), \
                            tempfile.TemporaryDirectory() as folder, socket.socket(type=socket.SOCK_DGRAM) as up:
                        up.bind(("127.0.0.1", 0))
                        up.settimeout(2)
                        log = Path(folder) / "packing.log"
                        plugins = [dict(type="cache", tag="store", args=dict(size=1024)),
                                   sequence("main", "$store", dict(matches="has_resp", exec="accept"),
                                            f"forward 127.0.0.1:{up.getsockname()[1]}")]
                        def exchange(client, addr):
                            q = b"\4test\0" + struct.pack("!HH", kind, 1)
                            for i, extra in enumerate([b"", opt, b""]):
                                client.sendto(struct.pack("!6H", i, 256, 1, 0, 0, bool(extra)) + q + extra, addr)
                                if not i:
                                    query, peer = up.recvfrom(2048)
                                    answer = query[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + q
                                    rr = struct.pack("!HHHIH", 0xc00c, kind, 1, 120, len(body))
                                    up.sendto(answer + rr + body, peer)
                                if not extra:
                                    self.assertEqual(client.recv(2048), struct.pack("!6H", i, 0x8380, 1, 0, 0, 0) + q)
                                elif n > 1025:
                                    self.assertFalse(select.select([client], [], [], .15)[0])
                                else:
                                    r = client.recv(2048)
                                    self.assertEqual(r[:22], struct.pack("!6H", i, 0x8180, 1, 1, 0, 1) + q)
                                    self.assertTrue(r.endswith(body + opt))
                            self.assertFalse(select.select([up], [], [], .02)[0])
                        def export(port):
                            conn = HTTPConnection("127.0.0.1", port, timeout=3)
                            try:
                                conn.request("GET", "/plugins/store/dump")
                                r = conn.getresponse()
                                data = r.read()
                                if n > 1025:
                                    self.assertEqual(r.status, 500)
                                    self.assertEqual(data, b"failed to pack msg, dns: buffer size too small\n")
                                else:
                                    self.assertEqual(r.status, 200)
                                    self.assertIn(body, gzip.decompress(data))
                            finally:
                                conn.close()
                        resolve(binary, plugins, [], exchange=exchange, after=export, log=log)
                        events = [json.loads(line) for line in log.read_text().splitlines()]
                        errors = [e["error"] for e in events if e["msg"] == "internal err: failed to pack resp msg"]
                        self.assertEqual(errors, ["dns: buffer size too small"] if n > 1025 else [])

    def test_short_response_cache_dump(self):
        samples = [(13, b"\x01h", 1), (20, b"\x01i", 1), (27, b"\x01g", 2),
                   (33, b"\0\1", 4), (35, b"\0\1", 5), (44, b"\x01", 1),
                   (51, b"\x01\0", 3), (52, b"\1\2", 1), (104, b"\0\1", 8),
                   (256, b"\0\1", 2), (257, b"\x80", 1), (62, b"\0\0\0\1", 2)]
        samples += [(k, b"", n) for k, n in [(19, 1), (25, 4), (29, 16), (37, 5), (43, 4), (48, 4),
                                              (50, 6), (55, 4), (63, 6), (106, 10), (108, 6), (109, 8)]]
        def fields(kind, body):
            return struct.pack("!HHIH", kind, 1, 120, len(body)) + body
        for writer, reader in [(GO, GO), (RUST, GO), (GO, RUST), (RUST, RUST)]:
            with self.subTest(writer=writer, reader=reader), tempfile.TemporaryDirectory() as folder, \
                    socket.socket(type=socket.SOCK_DGRAM) as up:
                up.bind(("127.0.0.1", 0))
                up.settimeout(2)
                path = Path(folder) / "short.dump"
                def plugins(last):
                    return [dict(type="cache", tag="store", args=dict(dump_file=str(path))),
                            sequence("main", "$store", dict(matches="has_resp", exec="accept"), last)]
                def check(client, addr, restored):
                    question = b"\x04test\0\0\xff\0\1"
                    for i in range(2):
                        client.sendto(struct.pack("!6H", i, 256, 1, 0, 0, 0) + question, addr)
                        header = struct.pack("!5H", 0x8180, 1, len(samples), 0, 0)
                        if not restored and not i:
                            req, peer = up.recvfrom(2048)
                            data = b"".join(b"\xc0\x0c" + fields(k, v) for k, v, _ in samples)
                            up.sendto(req[:2] + header + question + data, peer)
                        r = client.recv(2048)
                        self.assertEqual(r[:22], struct.pack("!H", i) + header + question)
                        pos = 22
                        for k, v, n in samples:
                            name, pos = self.read_wire_name(r, pos)
                            self.assertEqual(name, [b"test"])
                            kind, cls, ttl, size = struct.unpack_from("!HHIH", r, pos)
                            self.assertEqual((kind, cls), (k, 1))
                            self.assertTrue(0 < ttl <= 120)
                            self.assertEqual(r[pos+10:pos+10+size], v + bytes(n))
                            pos += 10 + size
                        self.assertEqual(pos, len(r))
                    self.assertFalse(select.select([up], [], [], .02)[0])
                forward = f"forward 127.0.0.1:{up.getsockname()[1]}"
                resolve(writer, plugins(forward), [], exchange=lambda c,a: check(c,a,False), dump_path=path)
                snapshot = gzip.decompress(path.read_bytes())
                for k, v, n in samples:
                    self.assertIn(fields(k, v + bytes(n)), snapshot)
                resolve(reader, plugins("reject 5"), [], exchange=lambda c,a: check(c,a,True))

    def test_uri_response_octets(self):
        # Go stores original targets in memory but packs them on both output
        # and dump. Restoring a dump therefore consumes one escape layer.
        opt = bytes.fromhex("00002904b0000000000000")
        dnssec = bytes.fromhex("00002904b0000080000000")
        prefix = b"\x00\x5c\x01\x02"
        cases = [
            (br"https://h.test/\097", b"https://h.test/a", b"https://h.test/a"),
            (br"urn:a\\097", br"urn:a\097", b"urn:aa"),
            (br"urn:a\000\255\z", b"urn:a\0\xffz", b"urn:a\0\xffz"),
            (b"urn:a\\", b"urn:a", b"urn:a"), (b"urn:a", b"urn:a", b"urn:a"),
            (br"urn:a\\097", br"urn:a\097", b"urn:aa"),  # mixed ANY answer
            (br"urn:a\\097", br"urn:a\097", b"urn:aa"),  # unsigned answer to DO
        ]
        for writer, reader in [(GO, GO), (RUST, GO), (GO, RUST), (RUST, RUST)]:
            with self.subTest(writer=writer, reader=reader), tempfile.TemporaryDirectory() as folder, \
                    socket.socket(type=socket.SOCK_DGRAM) as up:
                up.bind(("127.0.0.1", 0))
                up.settimeout(2)
                path = str(Path(folder) / "uri.dump")
                def plugins(last):
                    return [dict(type="cache", tag="store", args=dict(dump_file=path)),
                            dict(type="redirect", tag="alias", args=dict(rules=[f"{c}.src.test {c}.dst.test" for c in "abcdefg"])),
                            sequence("main", "$alias", "$store", dict(matches="has_resp", exec="accept"), last)]
                def check(client, addr, restored):
                    for i, (raw, once, twice) in enumerate(cases):
                        mixed = i == len(cases) - 2
                        do = i == len(cases) - 1
                        for seq, host in enumerate([b"dst", b"dst", b"src"]):
                            extra = dnssec if do else (opt if seq == 1 else b"")
                            name = b"\x01" + bytes([97+i]) + b"\x03" + host + b"\x04test\0"
                            question = name + struct.pack("!HH", 255 if mixed else 256, 1)
                            packet = struct.pack("!6H", seq, 256, 1, 0, 0, bool(extra)) + question + extra
                            client.sendto(packet, addr)
                            if not restored and seq == 0:
                                query, peer = up.recvfrom(4096)
                                self.assertEqual(query[12:12+len(question)], question)
                                answer = query[:2] + struct.pack("!5H", 0x8180, 1, 1 + mixed, 0, 0) + question
                                if mixed:
                                    answer += struct.pack("!HHHIH4B", 0xc00c, 1, 1, 120, 4, 192, 0, 2, 1)
                                rr = struct.pack("!HHHIH", 0xc00c, 256, 1, 120, len(prefix+raw))
                                up.sendto(answer + rr + prefix + raw, peer)
                            reply = client.recv(4096)
                            header = struct.pack("!6H", seq, 0x8180, 1, 1 + mixed + (host == b"src"), 0, bool(extra))
                            self.assertTrue(reply.startswith(header + question), reply)
                            body = prefix + (twice if restored else once)
                            self.assertTrue(reply.endswith(struct.pack("!H", len(body)) + body + extra), reply)
                    self.assertFalse(select.select([up], [], [], .02)[0])
                forward = f"forward 127.0.0.1:{up.getsockname()[1]}"
                resolve(writer, plugins(forward), [], exchange=lambda c,a: check(c,a,False), dump_path=path)
                resolve(reader, plugins("reject 5"), [], exchange=lambda c,a: check(c,a,True))

    def test_uri_response_sections(self):
        from itertools import product
        # Preserve pointers to the first MX exchange after the preceding
        # URI shrinks. The URI can occur in any of the three sections.
        def run(binary):
            rows = []
            with socket.socket(type=socket.SOCK_DGRAM) as up:
                up.bind(("127.0.0.1", 0))
                up.settimeout(2)
                plugins = [sequence("main", f"forward 127.0.0.1:{up.getsockname()[1]}")]
                def rr(kind, cls, body):
                    return struct.pack("!HHHIH", 0xc00c, kind, cls, 120, len(body)) + body
                def exchange(client, addr):
                    prefix = b"\0\x5c\0\1"
                    uri = prefix + br"urn:\097\\b"
                    once = prefix + br"urn:a\b"
                    mx = rr(15, 1, b"\0\1\4mail\xc0\x0c")
                    for op, klass, section, code in product((0, 4, 5), (1, 3), range(3), range(16)):
                        seq = len(rows)
                        q = b"\4test\0" + struct.pack("!HH", 255, klass)
                        flags = (op << 11) | 0x100
                        client.sendto(struct.pack("!6H", seq, flags, 1, 0, 0, 0)+q, addr)
                        req, peer = up.recvfrom(2048)
                        self.assertEqual(req[12:22], q)
                        counts = [0, 0, 0]
                        counts[section] = 4
                        fields = struct.pack("!5H", flags | 0x80c0 | code, 1, *counts)
                        first = rr(20, klass, b"\x01x") + rr(256, klass, uri)
                        ptr = struct.pack("!H", 0xc000 | (22+len(first)+14))
                        up.sendto(req[:2]+fields+q+first+mx+rr(15,1,b"\0\2"+ptr), peer)
                        r = client.recv(2048)
                        self.assertEqual(r[:22], struct.pack("!H", seq)+fields+q)
                        pos = 22
                        for k, value in [(20, b"\x01x\0"), (256, once), (15, b"\0\1"), (15, b"\0\2")]:
                            owner, pos = self.read_wire_name(r, pos)
                            self.assertEqual(owner, [b"test"])
                            kind, cls, ttl, n = struct.unpack_from("!HHIH", r, pos)
                            self.assertEqual((kind, cls, ttl), (k, 1 if k==15 else klass, 120))
                            pos += 10
                            end = pos+n
                            self.assertEqual(r[pos:pos+len(value)], value, (binary, seq))
                            pos += len(value)
                            if k == 15:
                                target, pos = self.read_wire_name(r, pos)
                                self.assertEqual(target, [b"mail", b"test"])
                            self.assertEqual(pos, end)
                        self.assertEqual(pos, len(r))
                        rows.append(tuple(counts))
                resolve(binary, plugins, [], exchange=exchange)
            return rows
        self.assertEqual(run(GO), run(RUST))

    def test_caa_tag_octets(self):
        # The resolver relays properties without interpreting tag syntax.
        # Include tags outside the issuer parser's ASCII / 15 byte limit.
        tags = [b"issue", b"IssueWild", b"x-vendor-tag", b"", b"a"*15,
                b"a"*16, b"a"*255, b"\xff\x00", b"example.org"]
        cases = [(257, bytes([flag, len(tag)]) + tag + b"example.test")
                 for tag in tags for flag in (0, 128, 255)]
        self.compare_debug_print_records(cases, check_body=True)
        # Use opaque values in all three sections and a non-standard tag.
        self.check_target_case(257, b"\x80\x0cx-vendor-tag", [b""] * 3)

    def test_caa_response_octets(self):
        opt = bytes.fromhex("00002904b0000000000000")
        dnssec = bytes.fromhex("00002904b0000080000000")
        cases = [
            (br"ca.example; foo=a\097", b"ca.example; foo=aa"),
            (br"ca.example; foo=a\\b", br"ca.example; foo=a\b"),
            (br"ca.example; foo=a\\097", br"ca.example; foo=a\097"),
            (b"ca.example; foo=a\\", b"ca.example; foo=a"),
            (b"ca.example", b"ca.example"),
        ]
        for binary, mode, ad, do in [(GO, "", False, False), (RUST, "", False, False),
                                     (RUST, "0", False, False), (RUST, "1", False, False),
                                     (RUST, "1", True, False), (GO, "", False, True),
                                     (RUST, "1", False, True), (RUST, "1", True, True)]:
            with self.subTest(binary=binary, mode=mode, ad=ad, do=do), socket.socket(type=socket.SOCK_DGRAM) as up:
                up.bind(("127.0.0.1", 0))
                up.settimeout(2)
                plugins = [
                    dict(type="cache", tag="store", args=dict(size=1024)),
                    sequence("main", "$store", dict(matches="has_resp", exec="accept"),
                             f"forward 127.0.0.1:{up.getsockname()[1]}"),
                ]
                env = ENV.copy()
                env.pop("MOSDNS_GO_CAA", None)
                if mode:
                    env["MOSDNS_GO_CAA"] = mode
                def exchange(client, addr):
                    for i, (raw, decoded) in enumerate(cases):
                        name = b"\x01" + bytes([97+i]) + b"\x04test\0"
                        q = name + struct.pack("!HH", 257, 1)
                        flags = 0x81a0 if ad else 0x8180
                        prefixes = [b"\x80\x05issue", b"\0\x09IssueWild"]
                        for seq, extra in enumerate([dnssec]*3 if do else [b"", opt, b""]):
                            packet = struct.pack("!6H", seq, 256, 1, 0, 0, bool(extra)) + q + extra
                            client.sendto(packet, addr)
                            if seq == 0:
                                req, peer = up.recvfrom(4096)
                                self.assertEqual(req[12:12+len(q)], q)
                                reply = req[:2] + struct.pack("!5H", flags, 1, 2, 0, 0) + q
                                for prefix in prefixes:
                                    data = prefix + raw
                                    reply += struct.pack("!HHHIH", 0xc00c, 257, 1, 120, len(data)) + data
                                up.sendto(reply, peer)
                            response = client.recv(4096)
                            header = struct.pack("!6H", seq, flags, 1, 2, 0, bool(extra))
                            self.assertEqual(response[:12+len(q)], header + q)
                            pos = 12 + len(q)
                            for prefix in prefixes:
                                owner = b"\xc0\x0c" if response[pos] == 192 else name
                                self.assertEqual(response[pos:pos+len(owner)], owner)
                                pos += len(owner)
                                kind, cls, ttl, size = struct.unpack_from("!HHIH", response, pos)
                                self.assertEqual((kind, cls), (257, 1))
                                self.assertTrue(0 < ttl <= 120)
                                repack = binary == GO or (mode == "1" and not ad)
                                self.assertEqual(response[pos+10:pos+10+size], prefix + (decoded if repack else raw))
                                pos += 10 + size
                            self.assertEqual(response[pos:], extra)
                    self.assertFalse(select.select([up], [], [], .05)[0])
                resolve(binary, plugins, [], env=env, exchange=exchange)

    def test_caa_mixed_sections(self):
        from itertools import product
        # The escape is part of the value, not the tag. The URI and CAA
        # targets both shrink, but the UDP cutoff uses the original sizes.
        tag = b"\x80\x04a\\20"
        raw = tag + br"ca.test\097"
        decoded = tag + b"ca.testa"
        uri = b"\0\1\0\2" + br"urn:\\097"
        custom = struct.pack("!HH", 65001, 3) + b"opt"
        def run(binary, mode):
            rows = []
            with socket.socket(type=socket.SOCK_DGRAM) as up:
                up.bind(("127.0.0.1", 0))
                up.settimeout(2)
                plugins = [sequence("main", "forward_edns0opt 65001", f"forward 127.0.0.1:{up.getsockname()[1]}")]
                def check(client, addr):
                    cases = product((0, 5), (1, 3), (0, 3, 0x123), range(3), (False, True), (1, 30))
                    for op, klass, code, section, do, n in cases:
                        seq = len(rows)
                        q = b"\4test\0" + struct.pack("!HH", 255, klass)
                        def opt(size, high):
                            return struct.pack("!BHHIH", 0, 41, size, high << 24 | do << 15, len(custom)) + custom
                        def rr(kind, data):
                            return struct.pack("!HHHIH", 0xc00c, kind, klass, 120, len(data)) + data
                        flags = 0x100 | op << 11
                        client.sendto(struct.pack("!6H", seq, flags, 1, 0, 0, 1)+q+opt(512, 0), addr)
                        query, peer = up.recvfrom(4096)
                        self.assertEqual(query[12:22], q)
                        counts = [0, 0, 1]
                        counts[section] += n + 1
                        flags |= 0x80c0 | (code & 15)
                        header = struct.pack("!5H", flags, 1, *counts)
                        tail = opt(1200, code >> 4)
                        up.sendto(query[:2]+header+q+rr(256, uri)+rr(257, raw)*n+tail, peer)
                        r = client.recv(4096)
                        self.assertLessEqual(len(r), 512)
                        kept = sum(struct.unpack_from("!HHH", r, 6)) - 2
                        self.assertTrue(0 < kept <= n)
                        if n > 1:
                            self.assertLess(kept, n)
                            flags |= 0x200
                        counts[section] -= n - kept
                        self.assertEqual(r[:22], struct.pack("!6H", seq, flags, 1, *counts) + q)
                        pos = 22
                        value = decoded if mode else raw
                        for kind, body in [(256, b"\0\1\0\2"+br"urn:\097")] + [(257, value)]*kept:
                            owner, pos = self.read_wire_name(r, pos)
                            self.assertEqual(owner, [b"test"])
                            expected = rr(kind, body)[2:]
                            self.assertEqual(r[pos:pos+len(expected)], expected, (binary, seq, mode))
                            pos += len(expected)
                        self.assertEqual(r[pos:], tail)
                        rows.append(kept)
                resolve(binary, plugins, [], exchange=check, env=dict(ENV, MOSDNS_GO_CAA=str(int(mode))))
            return rows
        expected = run(GO, True)
        for mode in (False, True):
            with self.subTest(mode=mode):
                self.assertEqual(run(RUST, mode), expected)

    def test_caa_cache_policy(self):
        # Switching off the compatibility setting on restart must restore
        # the exact upstream policy, including literal backslashes.
        prefix = b"\x80\5issue"
        raw = prefix + br"ca.example; foo=\097"
        decoded = prefix + b"ca.example; foo=a"
        with tempfile.TemporaryDirectory() as folder, socket.socket(type=socket.SOCK_DGRAM) as up:
            up.bind(("127.0.0.1", 0))
            up.settimeout(2)
            path = Path(folder) / "caa.dump"
            def plugins(action):
                return [dict(type="cache", tag="store", args=dict(dump_file=str(path))),
                        dict(type="redirect", tag="alias", args=dict(rules=["alias.test dst.test"])),
                        sequence("main", "$alias", "$store", dict(matches="has_resp", exec="accept"), action)]
            def check(client, addr, restored, expected):
                for seq, name in enumerate([b"\3dst", b"\5alias", b"\3dst"]):
                    q = name + b"\4test\0\x01\x01\0\1"
                    client.sendto(struct.pack("!6H", seq, 256, 1, 0, 0, 0) + q, addr)
                    if not restored and not seq:
                        query, peer = up.recvfrom(2048)
                        self.assertEqual(query[12:12+len(q)], q)
                        rr = struct.pack("!HHHIH", 0xc00c, 257, 1, 120, len(raw))
                        up.sendto(query[:2]+struct.pack("!5H", 0x8180, 1, 1, 0, 0)+q+rr+raw, peer)
                    r = client.recv(2048)
                    header = struct.pack("!6H", seq, 0x8180, 1, 1 + (seq == 1), 0, 0)
                    self.assertTrue(r.startswith(header + q), r)
                    self.assertTrue(r.endswith(struct.pack("!H", len(expected)) + expected), r)
                self.assertFalse(select.select([up], [], [], .02)[0])
            forward = f"forward 127.0.0.1:{up.getsockname()[1]}"
            resolve(RUST, plugins(forward), [], env=dict(ENV, MOSDNS_GO_CAA="1"),
                    exchange=lambda c,a: check(c,a,False,decoded), dump_path=path)
            saved = path.read_bytes()
            self.assertIn(raw, gzip.decompress(saved))
            for reader, mode, expected in [(RUST,"0",raw), (RUST,"1",decoded), (GO,"",decoded)]:
                with self.subTest(reader=reader, mode=mode):
                    path.write_bytes(saved)
                    resolve(reader, plugins("reject 5"), [], env=dict(ENV, MOSDNS_GO_CAA=mode),
                            exchange=lambda c,a: check(c,a,True,expected))

    def test_zone_octet_budget(self):
        for kind, fields, size in [(256, "URI 0 1", 4), (257, "CAA 0 issue", 7),
                                   (257, r"CAA 0 x\097", 7)]:
            for extra in (b"", bytes.fromhex("0000290200000000000000")):
                for delta in (-1, 0, 1):
                    for multiline in (False, True):
                        # The owner is compressed. The octets in the target,
                        # tag and value are counted in source spelling.
                        n = 512 - 22 - 12 - size - len(extra) + delta
                        value = r"\097"*(n//4) + "x"*(n%4)
                        if multiline:
                            value = r"\097"*((n-2)//4) + "\ny" + "x"*((n-2)%4)
                        rule = f'test. 120 IN {fields} "{value}"'
                        plugins = [dict(tag="zone", type="arbitrary", args=dict(rules=[rule])),
                                   dict(tag="store", type="cache", args=dict(size=32)),
                                   sequence("main", "$store", dict(matches="has_resp", exec="debug_print hit"),
                                            dict(matches="has_resp", exec="accept"), "$zone")]
                        def check(client, addr):
                            for i in range(2):
                                q = b"\x04test\0" + struct.pack("!HH", kind, 1)
                                client.sendto(struct.pack("!6H", i, 256, 1, 0, 0, bool(extra)) + q + extra, addr)
                                r = client.recv(4096)
                                flags = 0x8380 if delta > 0 else 0x8180
                                self.assertEqual(r[:12], struct.pack("!6H", i, flags, 1, int(delta<=0), 0, bool(extra)))
                        for binary in (GO, RUST):
                            with self.subTest(binary=binary, fields=fields, delta=delta, multiline=multiline, opt=bool(extra)):
                                with tempfile.TemporaryDirectory() as folder:
                                    log = Path(folder) / "budget.log"
                                    resolve(binary, plugins, [], exchange=check, log=log)
                                    events = [json.loads(line) for line in log.read_text().splitlines()]
                                    self.assertEqual(sum(e["msg"] == "hit" and "response" in e for e in events), 1)

    def test_caa_mixed_sources(self):
        rules = [r'test. 60 IN CAA 0 issue "a\\b"', r'test. 60 IN TYPE257 \# 11 000569737375655c303937']
        plugins = [dict(type="arbitrary", tag="zone", args=dict(rules=rules)),
                   dict(type="cache", tag="store", args=dict(size=32)),
                   sequence("main", "$store", dict(matches="has_resp", exec="accept"), "$zone")]
        for binary, mode in [(GO,"1"), (RUST,"1"), (RUST,"0")]:
            def check(client, addr):
                for i in range(2):
                    packet = struct.pack("!6H", i, 256, 1, 0, 0, 0) + b"\x04test\0\x01\x01\0\x01"
                    client.sendto(packet, addr)
                    reply = client.recv(4096)
                    self.assertEqual(reply[6:8], b"\0\x02")
                    self.assertIn(b"\0\x0a\0\x05issue" + br"a\b", reply)
                    self.assertTrue(reply.endswith(b"\0\x05issue" + (b"a" if mode=="1" else br"\097")), reply)
            resolve(binary, plugins, [], env=dict(ENV, MOSDNS_GO_CAA=mode), exchange=check)

    def test_zone_caa_tags(self):
        samples = [
            r'CAA 0 issue ""', r'CAA 128 x-vendor "ca.example; a=\\097"',
            r'CAA 255 x.test "a\.b"', r'CAA 1 tag\097 "ca.test"',
            r'CAA 0 x\032tag "ca.test; x=\097"', r'CAA 0 tag\255 "x"',
            r'CAA 0 foo "one\032two"', r'TYPE257 \# 6 8003782d7901',
        ]
        for rr in samples:
            with self.subTest(rr=rr):
                self.compare_zone_samples({257: rr})
        self.compare_zone_redirect(["target.test. 300 IN " + rr for rr in samples], (257,))

    def test_local_caa_octets(self):
        rule = r'test. 120 IN CAA 0 issue "ca.example; foo=a\\097"'
        plugins = [dict(type="arbitrary", tag="zone", args=dict(rules=[rule])),
                   dict(type="cache", tag="store", args=dict(size=1024)),
                   sequence("main", "$store", dict(matches="has_resp", exec="accept"), "$zone")]
        for binary in (GO, RUST):
            with self.subTest(binary=binary):
                def exchange(client, addr):
                    q = b"\x04test\0" + struct.pack("!HH", 257, 1)
                    for i in range(2):
                        client.sendto(struct.pack("!6H", i, 256, 1, 0, 0, 0) + q, addr)
                        response = client.recv(4096)
                        self.assertEqual(response[:22], struct.pack("!6H", i, 0x8180, 1, 1, 0, 0) + q)
                        self.assertTrue(response.endswith(b"\0\x05issue" + br"ca.example; foo=a\097"))
                resolve(binary, plugins, [], env=dict(ENV, MOSDNS_GO_CAA="1"), exchange=exchange)

    def test_srv_target_case(self):
        self.check_target_case(33, struct.pack("!3H", 1, 2, 443))

    def test_udp_string_budget(self):
        def string(raw):
            return bytes([len(raw)]) + raw

        def record(kind, raw):
            text = string(raw)
            if kind in (13, 20):
                return text + b"\0"
            if kind == 27:
                return text + b"\0\0"
            if kind == 35:
                return struct.pack("!HH", 11, 22) + b"\x01s" + text + b"\0\0"
            return text

        # Escapes cost two bytes for a quote or backslash, four for a
        # nonprintable octet. Use a compressed owner in the length estimate.
        cases = []
        for kind in (13, 16, 19, 20, 27, 35, 56, 99, 100, 258, 261):
            for opt in (b"", bytes.fromhex("0000290200000000000000")):
                for count in (1, 2):
                    first = [record(kind, b"abc")] if count == 2 else []
                    fixed = 22 + 12*count + sum(map(len, first)) + len(record(kind, b"")) + len(opt)
                    for delta in (-1, 0, 1):
                        remaining = 512 - fixed + delta - 4
                        raw = b'"\\' + b"\x80"*(remaining//4) + b"x"*(remaining%4)
                        cases.append((kind, first + [record(kind, raw)], opt, count - (delta > 0)))

        # Truncation still has to emit the empty ISDN subaddress
        # in every record that survives the cutoff.
        cases.append((20, [string(b"X")]*48, b"", 32))
        # Go budgets one length octet even if the ISDN subaddress is omitted.
        for delta in (-1, 0, 1):
            size = 512 - 22 - 12 - 2 + delta
            cases.append((20, [string(b"\x80"*(size//4) + b"x"*(size%4))], b"", int(delta <= 0)))

        def run(binary):
            with socket.socket(type=socket.SOCK_DGRAM) as up:
                up.bind(("127.0.0.1", 0))
                up.settimeout(2)
                plugins = [sequence("main", f"forward 127.0.0.1:{up.getsockname()[1]}")]
                def exchange(client, addr):
                    for i, (kind, records, opt, keep) in enumerate(cases):
                        with self.subTest(binary=binary, kind=kind, index=i):
                            q = b"\x04test\0" + struct.pack("!HH", kind, 1)
                            client.sendto(struct.pack("!6H", i, 256, 1, 0, 0, bool(opt)) + q + opt, addr)
                            req, peer = up.recvfrom(4096)
                            reply = req[:2] + struct.pack("!5H", 0x8180, 1, len(records), 0, 0) + q
                            for data in records:
                                reply += struct.pack("!HHHIH", 0xc00c, kind, 1, 120, len(data)) + data
                            up.sendto(reply, peer)
                            response = client.recv(4096)
                            flags = 0x8180 if keep == len(records) else 0x8380
                            self.assertEqual(response[:22], struct.pack("!6H", i, flags, 1, keep, 0, bool(opt)) + q)
                            self.assertLessEqual(len(response), 512)
                            pos = 22
                            for data in records[:keep]:
                                if kind == 20 and data[0] + 1 == len(data):
                                    data += b"\0"
                                owner = b"\xc0\x0c" if response[pos] == 192 else q[:-4]
                                rr = owner + struct.pack("!HHIH", kind, 1, 120, len(data)) + data
                                self.assertEqual(response[pos:pos+len(rr)], rr)
                                pos += len(rr)
                            self.assertEqual(response[pos:], bytes.fromhex("00002904b0000000000000") if opt else b"")
                resolve(binary, plugins, [], exchange=exchange)
        for binary in (GO, RUST):
            run(binary)

    def test_large_isdn_answer_budget(self):
        # Expanding a 63,022-byte TCP answer in full would exceed the
        # stream length field. The UDP client gets only the retained RRs.
        with socket.socket() as up:
            up.bind(("127.0.0.1", 0))
            up.listen()
            up.settimeout(3)
            plugins = [sequence("main", f"forward tcp://127.0.0.1:{up.getsockname()[1]}")]
            def check(client, addr):
                q = b"\x04test\0" + struct.pack("!HH", 20, 1)
                client.sendto(struct.pack("!6H", 1, 256, 1, 0, 0, 0) + q, addr)
                conn, _ = up.accept()
                with conn, conn.makefile("rb") as stream:
                    conn.settimeout(2)
                    req = stream.read(int.from_bytes(stream.read(2), "big"))
                    self.assertEqual(req[12:22], q)
                    rr = struct.pack("!HHHIH", 0xc00c, 20, 1, 120, 2) + b"\x01X"
                    wire = req[:2] + struct.pack("!5H", 0x8180, 1, 4500, 0, 0) + q + rr*4500
                    conn.sendall(struct.pack("!H", len(wire)) + wire)
                    reply = client.recv(4096)
                expected = struct.pack("!HHHIH", 0xc00c, 20, 1, 120, 3) + b"\x01X\0"
                self.assertEqual(reply, struct.pack("!6H", 1, 0x8380, 1, 32, 0, 0) + q + expected*32)
            for binary in (GO, RUST):
                resolve(binary, plugins, [], exchange=check)

    def test_complete_local_hinfo_budget(self):
        rule = 'test. 120 IN HINFO "' + '中'*42 + '" "x"'
        plugins = [dict(tag="zone", type="arbitrary", args=dict(rules=[rule])),
                   sequence("main", "$zone")]
        def check(client, addr):
            q = b"\x04test\0" + struct.pack("!HH", 13, 1)
            client.sendto(struct.pack("!6H", 1, 256, 1, 0, 0, 0) + q, addr)
            reply = client.recv(4096)
            self.assertEqual(reply[:22], struct.pack("!6H", 1, 0x8180, 1, 1, 0, 0) + q)
            self.assertTrue(reply.endswith(b"\x7e" + "中".encode()*42 + b"\x01x"))
        for binary in (GO, RUST):
            with self.subTest(binary=binary):
                resolve(binary, plugins, [], exchange=check)

    def test_local_string_budget(self):
        cases = [
            ("中"*90, b"\xff" + "中".encode()*85 + b"\x0f" + "中".encode()*5, False),
            (r"\065"*120, b"\x78" + b"A"*120, True),
            (r"\065"*119 + "x", b"\x78" + b"A"*119 + b"x", False),
            (r"\065"*119 + "xx", b"\x79" + b"A"*119 + b"xx", True),
        ]
        for binary in (GO, RUST):
            for i, (text, data, truncated) in enumerate(cases):
                with self.subTest(binary=binary, case=i):
                    plugins = [
                        dict(type="cache", tag="store", args=dict(size=1024)),
                        dict(type="arbitrary", tag="zone", args=dict(rules=[f'test. 120 IN TXT "{text}"'])),
                        sequence("main", "$store", dict(matches="has_resp", exec="accept"), "$zone"),
                    ]
                    def exchange(client, addr):
                        q = b"\x04test\0" + struct.pack("!HH", 16, 1)
                        for seq, size in enumerate((0, 0, 1200, 0)):
                            opt = struct.pack("!BHHIH", 0, 41, size, 0, 0) if size else b""
                            client.sendto(struct.pack("!6H", seq, 256, 1, 0, 0, bool(opt)) + q + opt, addr)
                            response = client.recv(4096)
                            tc = truncated and not size
                            header = struct.pack("!6H", seq, 0x8380 if tc else 0x8180, 1, not tc, 0, bool(opt))
                            self.assertEqual(response[:22], header + q)
                            if tc:
                                self.assertEqual(len(response), 22)
                            else:
                                self.assertTrue(response.endswith(struct.pack("!H", len(data)) + data + opt))
                    resolve(binary, plugins, [], exchange=exchange)

    def test_zone_string_segments(self):
        cases = [
            (13, 'HINFO "cpu\nos"', b"\x03cpu\x02os"),
            (13, r'HINFO "cpu\010os"', b"\x06cpu\nos\0"),
            (20, 'ISDN "123\n45"', b"\x03123\x0245"),
            (20, r'ISDN "123\01045"', b"\x06123\n45\0"),
            (100, 'UINFO "' + 'a'*255 + r'\065'*75 + '"', b"\xff" + b"a"*255),
            (20, 'ISDN "1" "2" "' + r'\065'*119 + '"', None),
            (16, 'TXT "' + 'a'*237 + '\n' + 'b'*237 + '"',
             b"\xff" + b"a"*237 + b"\n" + b"b"*17 + b"\xdc" + b"b"*220),
        ]
        for binary in (GO, RUST):
            for kind, rule, expected in cases:
                with self.subTest(binary=binary, kind=kind):
                    plugins = [dict(type="arbitrary", tag="zone", args=dict(rules=["test. IN " + rule])),
                               sequence("main", "$zone")]
                    def exchange(client, addr):
                        q = b"\x04test\0" + struct.pack("!HH", kind, 1)
                        client.sendto(struct.pack("!6H", 13, 256, 1, 0, 0, 0) + q, addr)
                        reply = client.recv(4096)
                        tc = expected is None
                        header = struct.pack("!6H", 13, 0x8380 if tc else 0x8180, 1, not tc, 0, 0)
                        self.assertEqual(reply[:22], header + q)
                        if tc:
                            self.assertEqual(len(reply), 22)
                        else:
                            self.assertTrue(reply.endswith(struct.pack("!H", len(expected)) + expected))
                    resolve(binary, plugins, [], exchange=exchange)

    def test_udp_budget_cache_and_tcp(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        question = b"\x04test\0" + struct.pack("!HH", 35, 1)
        opt = bytes.fromhex("00002904b0000000000000")
        data = struct.pack("!HH", 11, 22) + b"\xff" + bytes(range(255)) + b"\x07SIP+D2U\0\x02Mx\x07example\0"

        def packet(edns):
            return struct.pack("!6H", 55, 256, 1, 0, 0, edns) + question + (opt if edns else b"")

        def check(response, truncated, edns):
            header = struct.pack("!6H", 55, 0x8380 if truncated else 0x8180, 1, not truncated, 0, edns)
            self.assertEqual(response[:22], header + question)
            pos = 22
            if not truncated:
                owner = b"\xc0\x0c" if response[pos] == 192 else question[:-4]
                self.assertTrue(response[pos:].startswith(owner))
                pos += len(owner)
                kind, cls, ttl, size = struct.unpack_from("!HHIH", response, pos)
                self.assertEqual((kind, cls, size), (35, 1, len(data)))
                self.assertTrue(0 < ttl <= 120)
                self.assertEqual(response[pos+10:pos+10+size], data)
                pos += 10 + size
            self.assertEqual(response[pos:], opt if edns else b"")

        for binary in (GO, RUST):
            with self.subTest(binary=binary), socket.socket(type=socket.SOCK_DGRAM) as up:
                up.bind(("127.0.0.1", 0))
                up.settimeout(2)
                plugins = [
                    dict(type="cache", tag="store", args=dict(size=1024)),
                    sequence("main", "$store", dict(matches="has_resp", exec="accept"),
                             f"forward 127.0.0.1:{up.getsockname()[1]}"),
                    dict(type="tcp_server", args=dict(listen=f"127.0.0.1:{port}", entry="main")),
                ]
                def exchange(client, addr):
                    client.sendto(packet(False), addr)
                    req, peer = up.recvfrom(4096)
                    reply = req[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + question
                    up.sendto(reply + struct.pack("!HHHIH", 0xc00c, 35, 1, 120, len(data)) + data, peer)
                    check(client.recv(4096), True, False)
                    for edns in (False, True, False):
                        client.sendto(packet(edns), addr)
                        check(client.recv(4096), not edns, edns)
                    with socket.create_connection(("127.0.0.1", port), timeout=2) as tcp:
                        buf = packet(False)
                        tcp.sendall(struct.pack("!H", len(buf)) + buf)
                        with tcp.makefile("rb") as stream:
                            check(stream.read(struct.unpack("!H", stream.read(2))[0]), False, False)
                    self.assertFalse(select.select([up], [], [], .05)[0])
                resolve(binary, plugins, [], exchange=exchange)

    def test_binding_binary_alpn(self):
        # Each single-octet ID is opaque, including invalid UTF-8. Check
        # forwarding bytes and the escaped presentation independently.
        cases = []
        for kind in [64, 65]:
            for byte in range(256):
                params = struct.pack("!HH", 1, 5) + b"\x02h2\x01" + bytes([byte])
                params += struct.pack("!HHH", 3, 2, 443)
                cases.append((kind, b"\0\x01\x02Mx\x07example\0" + params))
        self.compare_debug_print_records(cases, check_body=True)

    def test_binding_binary_cache(self):
        params = bytes.fromhex("00000004000100030001000602ff80026833000200000003000201bb")
        normal = params.replace(b"\xff\x80", b"h2")
        for kind in [64, 65]:
            for order, suffixes in [
                ("binary", [params]*3), ("mixed", [params, normal, params]),
                ("ordinary", [normal]*3),
            ]:
                with self.subTest(kind=kind, order=order):
                    self.check_target_case(kind, b"\0\x01", suffixes)

    def test_naptr_flags(self):
        # The resolver relays the character strings without interpreting
        # application-specific flags or executing the replacement expression.
        prefix = struct.pack("!HH", 1, 2)
        cases = [(35, prefix + b"\x01" + bytes([flag]) + b"\x03sip\0\x02Mx\0")
                 for flag in range(256)]
        self.compare_debug_print_records(cases)
        self.check_target_case(35, prefix + b"\x04X!\0\xff\x03sip\0")

    def check_target_case(self, kind, prefix, params=None):
        # Each section has a distinct target. RDATA must stay uncompressed,
        # including when a redirect inserts a CNAME before the cached records.
        for writer, reader in [(RUST, GO), (GO, RUST), (RUST, RUST)]:
            with self.subTest(writer=writer, reader=reader), tempfile.TemporaryDirectory() as folder, \
                    socket.socket(type=socket.SOCK_DGRAM) as upstream:
                upstream.bind(("127.0.0.1", 0))
                upstream.settimeout(2)
                path = str(Path(folder) / f"{kind}.dump")
                base = [
                    dict(type="cache", tag="store", args=dict(dump_file=path)),
                    dict(type="redirect", tag="alias", args=dict(rules=["src.test dst.test"])),
                ]
                def plugins(last):
                    return [*base, sequence("main", "$alias", "$store",
                                            dict(matches="has_resp", exec="accept"), last)]
                targets = [b"\x03One\x04Test\0", b"\x03TWO\x04Test\0", b"\x03tHr\x04test\0"]
                if params:
                    targets[1] = b"\x03TWO\x04test\0"
                payloads = [prefix + target + suffix for target, suffix in zip(targets,params or [b""]*3,strict=True)]
                def ask(client, addr, miss, redirect):
                    name = b"\x03src" if redirect else b"\x03dst"
                    question = name + b"\x04test\0" + struct.pack("!HH", kind, 1)
                    client.sendto(struct.pack("!6H", 42, 256, 1, 0, 0, 0) + question, addr)
                    if miss:
                        query, peer = upstream.recvfrom(4096)
                        self.assertEqual(query[12:12+len(question)], question)
                        answer = query[:2] + struct.pack("!5H", 0x8180, 1, 1, 1, 1) + question
                        # Only SRV and NAPTR fixtures use a legacy compressed
                        # target. SVCB and HTTPS targets must be literal.
                        third = payloads[2] if params else payloads[2][:-6] + b"\xc0\x10"
                        for body in [*payloads[:2], third]:
                            answer += struct.pack("!HHHIH", 0xc00c, kind, 1, 120, len(body)) + body
                        upstream.sendto(answer, peer)
                    response = client.recv(4096)
                    header = struct.pack("!6H", 42, 0x8180, 1, 1+redirect, 1, 1)
                    self.assertTrue(response.startswith(header + question), response.hex())
                    for body in payloads:
                        self.assertIn(struct.pack("!H", len(body)) + body, response)
                def hits(client, addr):
                    ask(client, addr, False, False)
                    ask(client, addr, False, True)
                def fill(client, addr):
                    ask(client, addr, True, False)
                    hits(client, addr)
                forward = f"forward 127.0.0.1:{upstream.getsockname()[1]}"
                resolve(writer, plugins(forward), [], exchange=fill, dump_path=path)
                resolve(reader, plugins("reject 5"), [], exchange=hits)

    def test_debug_print_messages(self):
        plugins = [
            dict(type="arbitrary", tag="records", args=dict(rules=[
                "data.test. 60 IN MX 5 mail.test.", 'data.test. 45 IN TXT "hello world" "two"',
                "data.test. 75 IN CNAME host.test."])),
            sequence("main", "forward_edns0opt 65001 8", "$records",
                     dict(matches="!has_resp", exec="black_hole 192.0.2.9 2001:db8::11"),
                     "debug_print packet"),
        ]
        def exchange(client, dest):
            options = bytes.fromhex("fde900036162630008000700011800c00002")
            opt = bytes.fromhex("00002904d000008000") + struct.pack("!H", len(options)) + options
            for i, kind in enumerate([1, 28, 15, 16, 5, 1]):
                flags = 0x2110 if i == 5 else 0x0110
                packet = struct.pack("!6H", 110+i, flags, 1, 0, 0, 1)
                packet += b"\x04data\x04test\0" + struct.pack("!HH", kind, 1) + opt
                client.sendto(packet, dest)
                reply = client.recv(4096)
                self.assertEqual(reply[:2], packet[:2])
                self.assertTrue(reply[3] & 128)
        with tempfile.TemporaryDirectory() as folder:
            def run(binary):
                log = Path(folder) / ("go.log" if binary == GO else "rust.log")
                resolve(binary, plugins, [], log=log, exchange=exchange)
                events = [json.loads(line) for line in log.read_text().splitlines()]
                texts = [v.get("query") or v["response"] for v in events if v["msg"]=="packet"]
                self.assertEqual(len(texts), 12)
                return texts
            expected, actual = run(GO), run(RUST)
            self.assertIn(";; OPT PSEUDOSECTION:", expected[0])
            self.assertIn(";; ANSWER SECTION:", expected[1])
            for a, b in zip(expected, actual):
                with self.subTest(message=a[:44]):
                    self.assertEqual(a,b)

    def test_debug_print_cache_flags(self):
        with tempfile.TemporaryDirectory() as folder, socket.socket(type=socket.SOCK_DGRAM) as upstream:
            upstream.bind(("127.0.0.1", 0))
            upstream.settimeout(2)
            plugins = [
                dict(type="cache", tag="store", args=dict(size=1024)),
                dict(type="forward", tag="up", args=dict(upstreams=[
                    dict(addr="127.0.0.1:%d" % upstream.getsockname()[1])])),
                sequence("main", "$store",
                         dict(matches=["!has_resp","qname full:a"],exec="black_hole 192.0.2.9"),
                         dict(matches="!has_resp",exec="$up"), "debug_print packet"),
            ]
            def exchange(client, dest):
                for i, label in enumerate(b"aabbcc"):
                    question = bytes([1, label, 0, 0, 1, 0, 1])
                    packet = struct.pack("!6H", 201+i, 256, 1, 0, 0, 0) + question
                    client.sendto(packet, dest)
                    if i in (2,4):
                        data, peer = upstream.recvfrom(512)
                        self.assertEqual(data[12:19], question)
                        flags = 0x8100 if i == 2 else 0x8180
                        upstream.sendto(data[:2] + struct.pack("!5H", flags, 1, 1, 0, 0)
                                        + question + bytes.fromhex("c00c000100010000012c0004c0000209"), peer)
                    reply = client.recv(512)
                    self.assertEqual(reply[:4], packet[:2]+b"\x81\x80")
                    self.assertEqual(reply[-4:], bytes([192,0,2,9]))
            for binary in (GO, RUST):
                log = Path(folder) / ("go.log" if binary == GO else "rust.log")
                resolve(binary, plugins, [], log=log, exchange=exchange)
                events = [json.loads(line) for line in log.read_text().splitlines()]
                answers = [v["response"] for v in events if "response" in v and v["msg"]=="packet"]
                self.assertEqual(len(answers), 6)
                for i, answer in enumerate(answers):
                    self.assertIn(f"id: {201+i}\n", answer)
                    self.assertIn("flags: qr rd ra;" if i >= 4 else "flags: qr rd;", answer)

    def test_trace_preference_error(self):
        with tempfile.TemporaryDirectory() as folder, socket.socket(type=socket.SOCK_DGRAM) as up:
            up.bind(("127.0.0.1", 0))
            for binary in (GO, RUST):
                with self.subTest(binary=binary):
                    log = Path(folder) / ("go.log" if binary == GO else "rust.log")
                    plugins = [
                        dict(type="forward", tag="bad", args=dict(timeout_ms=80,
                             upstreams=[dict(addr="127.0.0.1:%d" % up.getsockname()[1])])),
                        sequence("main", "prefer_ipv4", "query_trace", "$bad", "accept"),
                    ]
                    resolve(binary, plugins, [("test", 28)], log=log)
                    events = [json.loads(line) for line in log.read_text().splitlines()]
                    errors = [v for v in events if v.get("result") == "error"]
                    self.assertEqual(sorted(v["qtype"] for v in errors), [1, 28])
                    self.assertTrue(all(v["exec"] == "$bad" for v in errors))
                    self.assertEqual([v["rcode"] for v in events if v["msg"] == "trace result"], [2])
                    self.assertEqual([v["error"] for v in events if v["msg"] == "reference query routine err"],
                                     ["context deadline exceeded"])

    def test_trace_failure_and_selection(self):
        with tempfile.TemporaryDirectory() as folder, socket.socket(type=socket.SOCK_DGRAM) as upstream:
            upstream.bind(("127.0.0.1", 0))
            upstream.settimeout(2)
            def run(binary):
                log = Path(folder) / ("go.log" if binary == GO else "rust.log")
                plugins = [
                    dict(type="forward", tag="resolver", args=dict(timeout_ms=200, upstreams=[
                        dict(addr="127.0.0.1:1", tag="unused"),
                        dict(addr="127.0.0.1:%d" % upstream.getsockname()[1], tag="selected")])),
                    sequence("sub", "query_summary child", "$resolver selected"),
                    sequence("main", "query_summary parent", "query_trace", "$sub"),
                ]
                def exchange(client, dest):
                    for i in range(2):
                        pkt = struct.pack("!6H", i, 256, 1, 0, 0, 0) + b"\x04test\0\0\x01\0\x01"
                        client.sendto(pkt, dest)
                        data, addr = upstream.recvfrom(4096)
                        if i == 0:
                            upstream.sendto(data[:2] + b"\x81\x83" + data[4:], addr)
                        self.assertEqual(client.recv(4096)[3] & 15, [3, 2][i])
                resolve(binary, plugins, [], log=log, exchange=exchange)
                events = [json.loads(line) for line in log.read_text().splitlines()]
                fields = ["msg", "exec", "tag", "forward", "index", "result", "rcode", "error"]
                relevant = [v for v in events if v["msg"] in ("child","parent","upstream error","entry err") or v["msg"].startswith("trace ")]
                self.assertEqual([v["rcode"] for v in relevant if v["msg"]=="trace result"], [3, 2])
                self.assertEqual([v["msg"] for v in relevant if "error" in v], ["upstream error","child","parent","entry err"])
                return [[v.get(k) for k in fields] for v in relevant]
            self.assertEqual(run(RUST), run(GO))

    def test_ecs_scope_interoperability(self):
        # Cache only the exact source network, even if the returned scope is
        # broader. A restored hit must echo scope but no unrelated options.
        def opt(body):
            return bytes.fromhex("00002904b000000000") + struct.pack("!H", len(body)) + body

        for writer, reader in [(RUST, GO), (GO, RUST), (RUST, RUST)]:
            with self.subTest(writer=writer, reader=reader), tempfile.TemporaryDirectory() as folder, \
                    socket.socket(type=socket.SOCK_DGRAM) as upstream:
                upstream.bind(("127.0.0.1", 0))
                upstream.settimeout(2)
                path = str(Path(folder) / "ecs.dump")
                plugins = [
                    dict(type="ecs_handler", tag="ecs", args=dict(forward=True)),
                    dict(type="cache", tag="cache", args=dict(dump_file=path)),
                    dict(type="forward", tag="up", args=dict(
                        upstreams=[dict(addr="127.0.0.1:%d" % upstream.getsockname()[1])])),
                    dict(type="fallback", tag="pick", args=dict(primary="up", secondary="up")),
                    sequence("main", "$ecs", "$cache", dict(matches="has_resp", exec="accept"), "$pick"),
                ]
                def ask(client, addr, subnet, miss):
                    q = b"\x04test\0\0\x01\0\x01"
                    option = bytes.fromhex("0008000700011800c000") + bytes([subnet])
                    scope = bytes.fromhex("0008000700011810c000") + bytes([subnet])
                    wire = struct.pack("!6H", 12, 256, 1, 0, 0, 1) + q.upper() + opt(option)
                    client.sendto(wire, addr)
                    if miss:
                        req, src = upstream.recvfrom(4096)
                        self.assertTrue(req.endswith(option))
                        a = req[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 1) + q
                        a += struct.pack("!HHHIH4B", 0xc00c, 1, 1, 120, 4, 192, 0, 2, subnet)
                        upstream.sendto(a + opt(scope + bytes.fromhex("000300020102")), src)
                    result = client.recv(4096)
                    self.assertEqual(result[7], 1)
                    self.assertTrue(result.endswith(opt(scope)), result.hex())
                    self.assertEqual(result[-1-len(opt(scope))], subnet)
                resolve(writer, plugins, [], exchange=lambda c, a: ask(c, a, 2, True), dump_path=path)
                def restore(c, a):
                    ask(c, a, 2, False)
                    ask(c, a, 3, True)
                    ask(c, a, 2, False)
                    ask(c, a, 3, False)
                resolve(reader, plugins, [], exchange=restore)

    def test_octet_additional_packing(self):
        with socket.socket(type=socket.SOCK_DGRAM) as upstream:
            upstream.bind(("127.0.0.1", 0))
            upstream.settimeout(2)
            plugins = [sequence("main", f"forward 127.0.0.1:{upstream.getsockname()[1]}")]
            def exchange(client, addr, kind, prefix):
                name = b"\x04test\0"
                question = name + b"\0\x01\0\x01"
                def extra(target):
                    return struct.pack("!HHIH", kind, 1, 60, len(prefix) + len(target)) + prefix + target
                for i, (raw, expected) in enumerate([
                    (br"https://host/\097\.\999\z" + b"\\", b"https://host/a.\xe7z"),
                    (br"a\000b\255c\\d", b"a\0b\xffc\\d"),
                    (br"\097"*256 + b"a", b"a"*257),
                    (b"", b""), (b"x"*1025, b"x"*1025), (b"x"*1026, None),
                ]):
                    packet = struct.pack("!6H", 42+i, 256, 1, 0, 0, 1) + question + b"\xc0\x0c" + extra(raw)
                    client.sendto(packet, addr)
                    if expected is not None:
                        data, peer = upstream.recvfrom(4096)
                        self.assertEqual(data[12:], question + name + extra(expected)
                                         + bytes.fromhex("00002904b0000000000000"))
                        upstream.sendto(data[:2] + struct.pack("!5H", 0x8180, 1, 0, 0, 0) + question, peer)
                    response = client.recv(4096)
                    self.assertEqual(response[:4], struct.pack("!HH", 42+i, 0x8182 if expected is None else 0x8180))
                self.assertFalse(select.select([upstream], [], [], .05)[0])
            for binary in (GO, RUST):
                for kind, prefix in [(256, struct.pack("!HH", 1, 2)),
                                     (257, b"\x80\x05issue"),
                                     (257, b"\0\x09IssueWild"),
                                     (257, b"\x80\x0cx-vendor-tag"),
                                     (257, b"\x01\x02\xff\0")]:
                    with self.subTest(binary=binary, kind=kind, prefix=prefix):
                        resolve(binary, plugins, [], exchange=lambda c, a: exchange(c, a, kind, prefix))

    def test_client_dns_trailing_data(self):
        with socket.socket() as tcp, socket.socket() as http:
            tcp.bind(("127.0.0.1", 0))
            http.bind(("127.0.0.1", 0))
            addr = tcp.getsockname()
            port = http.getsockname()[1]
        plugins = [
            sequence("main", "black_hole 192.0.2.1"),
            dict(type="tcp_server", args=dict(entry="main", listen=f"127.0.0.1:{addr[1]}")),
            dict(type="http_server", args=dict(listen=f"127.0.0.1:{port}",
                                               entries=[dict(path="/dns", exec="main")])),
        ]
        opt = bytes.fromhex("00002904d0000000000000")
        extra = bytes.fromhex("c00c0001000100000005000401020304")
        def run(binary):
            results = []
            def send(client, udp):
                with socket.create_connection(addr, timeout=2) as stream, stream.makefile("rb") as reader:
                    web = HTTPConnection("127.0.0.1", port, timeout=3)
                    try:
                        for record in (b"", opt, extra):
                            base = (struct.pack("!6H", 13, 256, 1, 0, 0, int(bool(record)))
                                    + b"\x03abc\0\0\1\0\1" + record)
                            for suffix in (b"", b"\0", opt, extra, b"discard-this-data"):
                                packet = base + suffix
                                client.sendto(packet, udp)
                                answer = client.recv(2048)
                                stream.sendall(struct.pack("!H", len(packet)) + packet)
                                size, = struct.unpack("!H", reader.read(2))
                                replies = [answer, reader.read(size)]
                                wire = base64.urlsafe_b64encode(packet).rstrip(b"=").decode()
                                for method in ("GET", "POST"):
                                    if method == "GET":
                                        web.request(method, "/dns?dns=" + wire,
                                                    headers={"Accept": "application/dns-message"})
                                    else:
                                        web.request(method, "/dns", packet,
                                                    {"Content-Type": "application/dns-message"})
                                    response = web.getresponse()
                                    self.assertEqual(response.status, 200)
                                    replies.append(response.read())
                                for reply in replies:
                                    self.assertIn(socket.inet_aton("192.0.2.1"), reply)
                                    self.assertNotIn(b"discard-this-data", reply)
                                    self.assertEqual(reply[11], int(record == opt))
                                    # Allow either a pointer or full owner name.
                                    results.append((reply[:21], reply[-25:] if record == opt else reply[-14:]))
                    finally:
                        web.close()
            resolve(binary, plugins, [], exchange=send)
            return results
        self.assertEqual(run(GO), run(RUST))

    def test_single_additional_record(self):
        original = b"\x05LoCal\x04TeSt\0"
        fields = bytes.fromhex("00010001")
        additional = struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("192.0.2.23")
        cname = b"\x01b\0" + struct.pack("!HHI", 5, 1, 60)
        cases = [(b"\xc0\x0c" + additional, original + additional),
                 (b"\xc0\x0c" + additional + b"discard-this-data", original + additional),
                 (cname + b"\0\x02\xc0\x0c", cname + struct.pack("!H", len(original)) + original)]
        # An absent ISDN subaddress is serialized as a second empty string.
        for kind, payload, expected_data in [
            (42, bytes.fromhex("00011804c0000201"), bytes.fromhex("00011803c00002")),
            (42, bytes.fromhex("00011803c000020002218520010db8ff0001000401020304000108010a"),
                 bytes.fromhex("00011803c000020002218520010db88000010000000108010a")),
            (256, b"\x80\x02", b"\x80\x02\0\0"), (257, b"\x80", b"\x80\0"),
            (10, b"", b""), (42, b"", b""), (20, b"\x041234", b"\x041234\0"),
            (20, b"\0", b"\0\0"), (20, b"\0\0", b"\0\0"),
        ]:
            h = struct.pack("!HHI", kind, 1, 60)
            cases.append((b"\xc0\x0c" + h + struct.pack("!H", len(payload)) + payload,
                          original + h + struct.pack("!H", len(expected_data)) + expected_data))
        for raw in ("2a", "2a01", "2a02", "2a03", "2a04", "2a81", "2a82", "2a83", "2aff"):
            payload = bytes.fromhex(raw)
            expected_data = payload.ljust(2, b"\0")
            h = struct.pack("!HHI", 260, 1, 60)
            cases.append((b"\xc0\x0c" + h + struct.pack("!H", len(payload)) + payload,
                          original + h + struct.pack("!H", len(expected_data)) + expected_data))
        for kind, payload in [(11,bytes.fromhex("c00002010680")),(22,b"\x47\x00"),
                              (38,b"\0" + socket.inet_pton(socket.AF_INET6, "2001:db8::1")),
                              (40,b"\0\x01\xc0\x0c"),(54,b"\xc0\x0c"),(66,b"\xc0\x0c"),(98,b""),(99,b"\x03spf\x02ok"),
                              (108,bytes(range(6))),(109,bytes(range(8))),
                              (256,b"\0\x01\0\x02https://example.com"),(110,b"unknown"),(127,b""),
                              (129,b"test"),(248,b"\xff"),(259,b""),(262,b"\xc0\x0c"),
                              (32767,b"opaque"),(32770,b""),(65000,b"\xc0\x0c"),
                              (65280,b"\xc0\x0c"),(65432,b"abc"),(65534,b"")]:
            opaque = struct.pack("!HHIH",kind,1,60,len(payload)) + payload
            cases.append((b"\xc0\x0c"+opaque, original+opaque))
        with socket.socket(type=socket.SOCK_DGRAM) as upstream:
            upstream.bind(("127.0.0.1", 0))
            upstream.settimeout(2)
            def exchange(client, addr):
                header = struct.pack("!6H",42,256 | opcode << 11,1,0,0,1)
                flags = 0x8183 if opcode==0 else (opcode << 11) | 0x8083
                client.sendto(header + original + fields + extra, addr)
                if forward:
                    packet, peer = upstream.recvfrom(2048)
                    target = bytes.fromhex("0178036f726700") + fields
                    self.assertEqual(packet[10:12], b"\0\2")
                    self.assertEqual(packet[12:], target + expected
                                     + bytes.fromhex("00002904b0000000000000"))
                    upstream.sendto(packet[:2] + struct.pack("!5H", flags, 1, 0, 0, 0) + target, peer)
                answer = client.recv(2048)
                self.assertEqual(struct.unpack("!6H", answer[:12]), (42, flags, 1, int(forward), 0, 0))
                self.assertEqual(answer[12:12+len(original)+4], original + fields)
            for binary in (GO, RUST):
                for forward in (False, True):
                    plugins = [sequence("main", "reject 3")]
                    if forward:
                        plugins = [dict(type="redirect",tag="alias",args=dict(rules=["local.test x.org"])),
                                   sequence("main", "$alias", f"forward 127.0.0.1:{upstream.getsockname()[1]}")]
                    for opcode in (0,4,5):
                        for extra, expected in cases:
                            with self.subTest(binary=binary, forward=forward, extra=extra, opcode=opcode):
                                resolve(binary, plugins, [], exchange=exchange)

    def test_unusual_additional_wire(self):
        # Type 255 has a Go RR implementation with no fields. The other
        # codes here have names for questions but opaque record data.
        cases = [(kind, data) for kind in (0, 34, 103, 251, 252, 253, 254, 65535)
                 for data in (b"", b"abc", b"\xc0\x0c")]
        cases.append((255, b""))
        cases.extend((260, bytes.fromhex(s)) for s in (
            "2a", "2a01", "2a02", "2a03", "2a04", "2a81", "2a82", "2a83", "2aff"))
        question = b"\x01a\0\0\1\0\1"
        opt = bytes.fromhex("00002904b0000000000000")
        def run(binary):
            with socket.socket(type=socket.SOCK_DGRAM) as upstream, tempfile.TemporaryDirectory() as tmp:
                upstream.bind(("127.0.0.1", 0))
                upstream.settimeout(2)
                log = Path(tmp) / "events.log"
                plugins = [sequence("main", "debug_print packet",
                                    f"forward 127.0.0.1:{upstream.getsockname()[1]}")]
                def check(client, addr):
                    for i, (kind, data) in enumerate(cases):
                        with self.subTest(binary=binary, kind=kind, data=data):
                            rr = struct.pack("!HHHIH", 0xc00c, kind, 1, 60, len(data)) + data
                            client.sendto(struct.pack("!6H", i, 256, 1, 0, 0, 1) + question + rr, addr)
                            packet, peer = upstream.recvfrom(4096)
                            expected = b"\x2a\0" if kind == 260 and len(data) == 1 else data
                            flat = b"\x01a\0" + struct.pack("!HHIH", kind, 1, 60, len(expected)) + expected
                            self.assertEqual(packet[2:], struct.pack("!5H", 256, 1, 0, 0, 2) + question + flat + opt)
                            reply = struct.pack("!5H", 0x8183, 1, 0, 0, 0) + question
                            upstream.sendto(packet[:2] + reply, peer)
                            self.assertEqual(client.recvfrom(4096), (struct.pack("!H", i) + reply, addr))

                resolve(binary, plugins, [], exchange=check, log=log)
                events = [json.loads(line) for line in log.read_text().splitlines()]
                rows = [event["query"] for event in events if event["msg"] == "packet" and "query" in event]
                self.assertEqual(len(rows), len(cases))
                return rows
        for case, go, rust in zip(cases, run(GO), run(RUST), strict=True):
            with self.subTest(case=case):
                self.assertIn(";; ADDITIONAL SECTION:", go)
                self.assertEqual(go, rust)

    def read_wire_name(self, wire, pos):
        labels = []
        end = None
        seen = set()
        while True:
            self.assertNotIn(pos, seen)
            seen.add(pos)
            n = wire[pos]
            if n >= 192:
                if end is None:
                    end = pos + 2
                target = struct.unpack_from("!H", wire, pos)[0] & 0x3fff
                self.assertLess(target, pos)
                pos = target
            elif n:
                self.assertLess(n, 64)
                labels.append(wire[pos+1:pos+1+n])
                pos += 1+n
            else:
                return labels, end if end is not None else pos+1

    def test_legacy_name_budget(self):
        with socket.socket(type=socket.SOCK_DGRAM) as up:
            up.bind(("127.0.0.1", 0))
            up.settimeout(2)
            plugins = [sequence("main", f"forward 127.0.0.1:{up.getsockname()[1]}")]
            def check(client, addr):
                for kind in (3, 4, 7, 8, 9, 14):
                    for name in (b"\x04test\0", b"\x3f" + b"x"*63 + b"\x04test\0"):
                        data = b"\xc0\x0c"*(2 if kind == 14 else 1)
                        rr = struct.pack("!HHHIH", 0xc00c, kind, 1, 120, len(data)) + data
                        q = name + struct.pack("!HH", kind, 1)
                        limit = (512 - 12 - len(q)) // len(rr)
                        for count in (24, limit, limit+1):
                            client.sendto(struct.pack("!6H", kind, 256, 1, 0, 0, 0) + q, addr)
                            p, peer = up.recvfrom(4096)
                            self.assertEqual(p[12:12+len(q)], q)
                            up.sendto(p[:2] + struct.pack("!5H", 0x8180, 1, count, 0, 0) + q + rr*count, peer)
                            reply = client.recv(4096)
                            n = min(count, limit)
                            flags = 0x8380 if n < count else 0x8180
                            expected = struct.pack("!6H", kind, flags, 1, n, 0, 0) + q + rr*n
                            self.assertEqual(reply, expected, (kind, len(name), count))
            for binary in (GO, RUST):
                with self.subTest(binary=binary):
                    resolve(binary, plugins, [], exchange=check)

    def test_legacy_name_relocation(self):
        for counts in [(8, 0, 0), (1, 1, 6), (0, 2, 6)]:
            with self.subTest(counts=counts):
                self.check_legacy_name_relocation(counts, 0)
        self.check_legacy_name_relocation((0, 2, 6), 3)

    def check_legacy_name_relocation(self, counts, rcode):
        # An empty SOA grows by 20 octets, moving the following NS
        # target. MD, MF, MB, MG, MR and both MINFO names point at it.
        with socket.socket(type=socket.SOCK_DGRAM) as up:
            up.bind(("127.0.0.1", 0))
            up.settimeout(2)
            plugins = [dict(tag="alias", type="redirect", args=dict(rules=["source.test test"])),
                       sequence("main", "$alias", "cache 1024", dict(matches="has_resp", exec="accept"),
                                f"forward 127.0.0.1:{up.getsockname()[1]}")]
            def check(client, addr):
                dst = b"\x04test\0"
                src = b"\x06source\x04test\0"
                fields = struct.pack("!HH", 255, 1)
                def rr(kind, data):
                    return struct.pack("!HHHIH", 0xc00c, kind, 1, 120, len(data)) + data
                types = [3, 4, 7, 8, 9, 14]
                records = rr(6, b"") + rr(2, b"\x02ns\xc0\x0c")
                records += b"".join(rr(k, b"\xc0\x2e"*(2 if k == 14 else 1)) for k in types)
                for i, host in enumerate([dst, src, dst]):
                    q = host + fields
                    client.sendto(struct.pack("!6H", i, 256, 1, 0, 0, 0) + q, addr)
                    if not i:
                        p, peer = up.recvfrom(4096)
                        self.assertEqual(p[12:22], q)
                        up.sendto(p[:2] + struct.pack("!5H", 0x8180 | rcode, 1, *counts) + q + records, peer)
                    self.assertEqual(select.select([client, up], [], [], 2)[0], [client])
                    r = client.recv(4096)
                    kinds = ([5] if host == src else []) + [6, 2] + types
                    header = struct.pack("!6H", i, 0x8180 | rcode, 1, counts[0]+(host == src), *counts[1:]) + q
                    self.assertTrue(r.startswith(header))
                    pos = len(header)
                    for k in kinds:
                        owner, pos = self.read_wire_name(r, pos)
                        self.assertEqual(owner, [b"source", b"test"] if k == 5 else [b"test"])
                        kind, cls, ttl, n = struct.unpack_from("!HHIH", r, pos)
                        self.assertEqual((kind, cls), (k, 1))
                        self.assertTrue(0 < ttl <= 120)
                        pos += 10
                        end = pos + n
                        if k == 6:
                            self.assertEqual(r[pos:end], bytes(20))
                            pos = end
                        else:
                            for _ in range(2 if k == 14 else 1):
                                labels, pos = self.read_wire_name(r, pos)
                                self.assertEqual(labels, [b"test"] if k == 5 else [b"ns", b"test"], (i, k))
                        self.assertEqual(pos, end)
                    self.assertEqual(pos, len(r))
            for binary in (GO, RUST):
                with self.subTest(binary=binary):
                    resolve(binary, plugins, [], exchange=check)

    def test_short_record_sections(self):
        for rcode in (0, 3):
            with self.subTest(rcode=rcode):
                self.check_short_record_sections(rcode)

    def check_short_record_sections(self, rcode):
        samples = json.loads((Path(__file__).parent / "testdata" / "zone.json").read_text())
        records = [(int(k), b"") for k in samples if k not in ("24", "46")]
        records += [(13, b"\x01x"), (20, b"\x01a"), (27, b"\x01x"), (33, b"\0\x01"),
                    (35, b"\0\x01\0\x02\x01x"), (256, b"\0\x01"), (257, b"\x80")]
        def run(binary):
            rows = []
            with socket.socket(type=socket.SOCK_DGRAM) as up:
                up.bind(("127.0.0.1", 0))
                up.settimeout(2)
                plugins = [sequence("main", f"forward 127.0.0.1:{up.getsockname()[1]}")]
                def check(client, addr):
                    name = b"\x04test\0"
                    q = name + struct.pack("!HH", 1, 1)
                    def rr(code, data):
                        return struct.pack("!HHHIH", 0xc00c, code, 1, 120, len(data)) + data
                    answer = b"" if rcode else rr(1, b"\xc0\0\x02\x01")
                    for code, data in records:
                        for ns, ar in [(1, 0), (0, 1), (4, 38), (42, 1)]:
                            opt = bytes.fromhex("0000290200000000000000") if ar else b""
                            client.sendto(struct.pack("!6H", 23, 256, 1, 0, 0, bool(opt)) + q + opt, addr)
                            req, peer = up.recvfrom(4096)
                            self.assertEqual(req[12:12+len(q)], q)
                            wire = req[:2] + struct.pack("!5H", 0x8180 | rcode, 1, bool(answer), ns, ar) + q
                            up.sendto(wire + answer + rr(code, data)*(ns+ar), peer)
                            r = client.recv(4096)
                            self.assertLessEqual(len(r), 512)
                            self.assertEqual(r[12:12+len(q)], q)
                            id_, flags, qd, an, n, a = struct.unpack_from("!6H", r)
                            a -= bool(opt)
                            self.assertEqual((id_, qd, an), (23, 1, bool(answer)), (binary, code, ns, ar, r))
                            self.assertTrue(0 <= n <= ns and 0 <= a <= ar and (n == ns or a == 0))
                            self.assertEqual(flags, rcode | (0x8180 if (n, a) == (ns, ar) else 0x8380))
                            pos = 12 + len(q)
                            values = []
                            for i in range(an+n+a):
                                labels, pos = self.read_wire_name(r, pos)
                                self.assertEqual(labels, [b"test"])
                                typ, cls, ttl, size = struct.unpack_from("!HHIH", r, pos)
                                self.assertEqual((typ, cls, ttl), (code if i >= an else 1, 1, 120))
                                pos += 10
                                value = r[pos:pos+size]
                                self.assertEqual(len(value), size)
                                self.assertEqual(value, data.ljust(size, b"\0") if i >= an else answer[12:])
                                values.append(value)
                                pos += size
                            self.assertEqual(r[pos:], bytes.fromhex("00002904b0000000000000") if opt else b"")
                            rows.append((code, ns, ar, n, a, values))
                resolve(binary, plugins, [], exchange=check)
            return rows
        for go, rust in zip(run(GO), run(RUST), strict=True):
            with self.subTest(code=go[0], ns=go[1], ar=go[2]):
                self.assertEqual(go, rust)

    def test_mixed_short_responses(self):
        # An RR's type determines its default fields even when the query
        # type or class differs. The DO bit and echoed options must survive.
        samples = json.loads((Path(__file__).parent / "testdata" / "zone.json").read_text())
        short = [(int(k), 1, b"") for k in samples if k not in ("24", "46")]
        short += [(13, 1, b"\x01x"), (20, 1, b"\x01X"), (27, 1, b"\x01Y"),
                  (33, 1, b"\0\1"), (35, 1, bytes(4)+b"\x01a"), (256, 1, b"\0\1"), (257, 1, b"\x80")]
        custom = struct.pack("!HH", 65001, 3) + b"opt"
        address = (1, 1, b"\xc0\0\x02\x01")
        cases = []
        for kind, cls, body in short:
            for count in (1, 42):
                records = [(kind, cls, body)] * count
                cases.extend([
                    (1, [address]+records, None, b"", 0),
                    (28, records+[(28, 1, bytes(16))], False, b"", 0),
                    (kind, [(kind, 3, body)]*count, None, b"", 0),
                    (1, [address]+[(kind, 3, body)]*count, True, custom, 0),
                    (65001, [(65001, 1, b"\xc0\x0c")]+records, False, b"", 0),
                    (kind, records, False, custom, 0),
                    (kind, records, True, b"", 0),
                    (kind, records, True, custom, 0),
                ])
        cases += [(6, [(6, 1, b"")]*count, None, b"", code) for count in (1, 42) for code in range(16)]
        def run(binary):
            rows = []
            with socket.socket(type=socket.SOCK_DGRAM) as up:
                up.bind(("127.0.0.1", 0))
                up.settimeout(2)
                plugins = [sequence("main", "forward_edns0opt 65001", f"forward 127.0.0.1:{up.getsockname()[1]}")]
                def check(client, addr):
                    for i, (kind, records, do, body, rcode) in enumerate(cases):
                        def opt(size):
                            if do is None:
                                return b""
                            return struct.pack("!BHHIH", 0, 41, size, 0x8000 if do else 0, len(body)) + body
                        q = b"\x04test\0" + struct.pack("!HH", kind, 1)
                        ar = do is not None
                        client.sendto(struct.pack("!6H", i, 256, 1, 0, 0, ar)+q+opt(512), addr)
                        req, peer = up.recvfrom(4096)
                        self.assertEqual(req[12:22], q)
                        hdr = req[:2] + struct.pack("!5H", 0x8180 | rcode, 1, len(records), 0, ar)
                        data = b"".join(struct.pack("!HHHIH", 0xc00c, k, c, 120, len(b))+b for k, c, b in records)
                        up.sendto(hdr+q+data+opt(512), peer)
                        r = client.recv(4096)
                        self.assertLessEqual(len(r), 512)
                        n = int.from_bytes(r[6:8], "big")
                        self.assertTrue(0 < n <= len(records))
                        flags = (0x8380 if n < len(records) else 0x8180) | rcode
                        self.assertEqual(r[:22], struct.pack("!6H", i, flags, 1, n, 0, ar)+q)
                        pos, values = 22, []
                        for code, cls, original in records[:n]:
                            owner, pos = self.read_wire_name(r, pos)
                            self.assertEqual(owner, [b"test"])
                            typ, actual, ttl, size = struct.unpack_from("!HHIH", r, pos)
                            self.assertEqual((typ, actual, ttl), (code, cls, 120))
                            pos += 10
                            value = r[pos:pos+size]
                            self.assertEqual(len(value), size)
                            self.assertEqual(value, original.ljust(size, b"\0"))
                            values.append(value)
                            pos += size
                        self.assertEqual(r[pos:], opt(1200))
                        rows.append(values)
                resolve(binary, plugins, [], exchange=check)
            return rows
        for i, (go, rust) in enumerate(zip(run(GO), run(RUST), strict=True)):
            with self.subTest(i=i, kind=cases[i][0]):
                self.assertEqual(go, rust)

    def test_short_answer_chains(self):
        samples = json.loads((Path(__file__).parent / "testdata" / "zone.json").read_text())
        # 5 is the alias itself, 24 and 46 are signatures.
        bodies = [(int(k), b"") for k in samples if k not in ("5", "24", "46")]
        bodies += [(13, b"\x01X"), (20, b"\x01X"), (27, b"\x01X"), (33, b"\0\x01"),
                   (35, b"\0\1\0\2\x01x"), (256, b"\0\1"), (257, b"\x80")]
        cases = [(kind, [(kind, data)]*n) for kind, data in bodies for n in (1, 42)]
        # Test a mixed ANY response, and MX pointers whose offsets change
        # when an earlier record grows. Put the empty RR first and last.
        mx = b"\0\x05\x04mail\x04test\0"
        mix = [(1, b"\xc0\0\2\1"), (6, b""), (15, mx), (33, b""), (13, b"\x01X")]
        cases += [(255, mix), (255, mix[::-1]), (15, [(15, b""), (15, mx), (15, mx)]),
                  (15, [(15, mx), (15, b"")]), (15, [(15, mx), (15, b"")]*18)]
        # Re-emit pointers into MX exchanges after earlier defaults grow.
        cases += [(1, mix + [(15, mx)]), (28, mix[::-1] + [(15, mx)]),
                  (16, [(16, b"\x01a"), (6, b""), (15, mx), (15, mx)]*12)]
        compact = {code: prefix + b"\0\1\x40" for code, prefix in
                   [(30, b"\0"), (47, b"\0"), (50, b"\1\0\0\1\0\0"), (62, bytes(6))]}
        cases.extend((kind, [(kind, data[:-2]+b"\2\x40\0"), (15, mx), (15, mx)])
                     for kind, data in compact.items())
        cases.append((37, [(37, bytes(5))]))
        def run(binary):
            rows = []
            with socket.socket(type=socket.SOCK_DGRAM) as up:
                up.bind(("127.0.0.1", 0))
                up.settimeout(2)
                rules = [f"s{i}.test d{i}.test" for i in range(2*len(cases))]
                plugins = [dict(tag="alias", type="redirect", args=dict(rules=rules)),
                           dict(tag="store", type="cache", args=dict(size=16384)),
                           sequence("main", "$alias", "$store", dict(matches="has_resp", exec="accept"),
                                    f"forward 127.0.0.1:{up.getsockname()[1]}")]
                def check(client, addr):
                    for i, (kind, records) in enumerate(cases*2):
                        def name(letter):
                            label = f"{letter}{i}".encode()
                            return bytes([len(label)]) + label + b"\x04test\0"
                        src, dst, end = name("s"), name("d"), name("t")
                        upstream_alias = i >= len(cases)
                        terminal = end if upstream_alias else dst
                        fields = struct.pack("!HH", kind, 1)
                        for seq, (host, opt) in enumerate([(src, b""), (dst, b""),
                                                           (src, bytes.fromhex("0000290200000000000000"))]):
                            q = host + fields
                            client.sendto(struct.pack("!6H", seq, 256, 1, 0, 0, bool(opt)) + q + opt, addr)
                            if not seq:
                                req, peer = up.recvfrom(4096)
                                self.assertEqual(req[12:12+len(q)], dst + fields)
                                answers = [(terminal, code, data) for code, data in records]
                                if upstream_alias:
                                    answers.insert(0, (dst, 5, end))
                                wire = req[:2] + struct.pack("!5H", 0x8180, 1, len(answers), 0, 0) + dst + fields
                                for owner, code, data in answers:
                                    wire += owner + struct.pack("!HHIH", code, 1, 120, len(data)) + data
                                up.sendto(wire, peer)
                            self.assertEqual(select.select([client, up], [], [], 2)[0], [client], (i, seq))
                            r = client.recv(4096)
                            pos = 12 + len(q)
                            self.assertLessEqual(len(r), 512)
                            self.assertEqual(r[12:pos], q)
                            n = int.from_bytes(r[6:8], "big")
                            expected = answers if host == dst else [(src, 5, dst)] + answers
                            self.assertTrue(0 < n <= len(expected), (binary, i, seq, r))
                            flags = 0x8380 if n < len(expected) else 0x8180
                            self.assertEqual(r[:12], struct.pack("!6H", seq, flags, 1, n, 0, bool(opt)))
                            values = []
                            for owner, code, original in expected[:n]:
                                labels, pos = self.read_wire_name(r, pos)
                                self.assertEqual(labels, self.read_wire_name(owner, 0)[0])
                                typ, cls, ttl, size = struct.unpack_from("!HHIH", r, pos)
                                self.assertEqual((typ, cls), (code, 1))
                                self.assertTrue(0 < ttl <= 120)
                                if owner == src:
                                    self.assertEqual(ttl, 1)
                                pos += 10
                                body = r[pos:pos+size]
                                self.assertEqual(len(body), size)
                                if code == 5 or (code == 15 and original):
                                    offset = 0 if code == 5 else 2
                                    labels, stop = self.read_wire_name(r, pos+offset)
                                    self.assertEqual(stop, pos+size)
                                    self.assertEqual(labels, self.read_wire_name(original, offset)[0])
                                    self.assertEqual(body[:offset], original[:offset])
                                    body = original
                                elif code in compact and original:
                                    self.assertEqual(body, compact[code])
                                else:
                                    self.assertEqual(body, original.ljust(size, b"\0"))
                                values.append((code, body))
                                pos += size
                            self.assertEqual(r[pos:], bytes.fromhex("00002904b0000000000000") if opt else b"")
                            rows.append((i, seq, kind, values))
                resolve(binary, plugins, [], exchange=check)
            return rows
        for go, rust in zip(run(GO), run(RUST), strict=True):
            with self.subTest(i=go[0], seq=go[1], kind=go[2]):
                self.assertEqual(go, rust)

    def test_empty_forwarded_records(self):
        samples = json.loads((Path(__file__).parent / "testdata" / "zone.json").read_text())
        cases = [(int(k), b"") for k in samples if k not in ("24", "46")]
        cases.extend([(256, b"\x80\x03"), (257, b"\x80")])
        for qclass in (0, 1, 2, 3, 4, 254, 255, 32769, 65001, 65535):
            with self.subTest(qclass=qclass):
                self.compare_forwarded_fields(cases, qclass=qclass)

    def test_short_record_class_cache(self):
        # All entries have the same name and type. A collision can
        # suppress an upstream request or return a sibling's TTL.
        classes = (0, 1, 2, 3, 4, 65, 97, 254, 255, 32769, 65001, 65535)
        with socket.socket(type=socket.SOCK_DGRAM) as up:
            up.bind(("127.0.0.1", 0))
            up.settimeout(2)
            plugins = [sequence("main", "cache 1024", dict(matches="has_resp", exec="accept"),
                                f"forward 127.0.0.1:{up.getsockname()[1]}")]
            def check(client, addr):
                for hit in (False, True):
                    for i in (reversed(range(len(classes))) if hit else range(len(classes))):
                        cls = classes[i]
                        q = b"\x04test\0" + struct.pack("!HH", 6, cls)
                        ttl = 120 + 60*i
                        client.sendto(struct.pack("!6H", i, 256, 1, 0, 0, 0) + q, addr)
                        if not hit:
                            self.assertEqual(select.select([client, up], [], [], 2)[0], [up])
                            req, peer = up.recvfrom(4096)
                            self.assertEqual(req[12:12+len(q)], q)
                            rr = struct.pack("!HHHIH", 0xc00c, 6, cls, ttl, 0)
                            up.sendto(req[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + q + rr, peer)
                        self.assertEqual(select.select([client, up], [], [], 2)[0], [client])
                        r = client.recv(4096)
                        header = struct.pack("!6H", i, 0x8180, 1, 1, 0, 0) + q
                        self.assertTrue(r.startswith(header))
                        labels, pos = self.read_wire_name(r, len(header))
                        self.assertEqual(labels, [b"test"])
                        kind, actual, remaining, size = struct.unpack_from("!HHIH", r, pos)
                        self.assertEqual((kind, actual, size), (6, cls, 20))
                        self.assertTrue(ttl - 30 < remaining <= ttl)
                        self.assertEqual(r[pos+10:], bytes(20))
            for binary in (GO, RUST):
                with self.subTest(binary=binary):
                    resolve(binary, plugins, [], exchange=check)

    def test_partial_forwarded_records(self):
        # Each set gives the valid field boundaries, including the
        # boundary before an omitted domain name.
        fields = [(13, b"\x01X\x01Y", {2, 4}), (20, b"\x01X\x01Y", {2, 4}),
                  (27, b"\x01X\x01Y\x01Z", {2, 4, 6}),
                  (33, b"\0\x01\0\x02\0\x03", {2, 4, 6}),
                  (35, b"\0\x01\0\x02\x01a\x03sip\x02xx", {2, 4, 6, 10, 13}),
                  (256, b"\0\x01\0\x02", {2, 4}), (257, b"\x80\x04test", {1, 6})]
        cases = [(kind, b"\0\x05") for kind in (15, 18, 21, 26, 36, 64, 65, 107)]
        invalid = set()
        for kind, data, ends in fields:
            for size in range(1, len(data)+1):
                if size not in ends:
                    invalid.add(len(cases))
                cases.append((kind, data[:size]))
        self.compare_forwarded_fields(cases, invalid)

    def compare_forwarded_fields(self, cases, invalid=(), qclass=1, expanded=None):
        with socket.socket(type=socket.SOCK_DGRAM) as up:
            up.bind(("127.0.0.1", 0))
            up.settimeout(1)
            plugins = [dict(type="forward", tag="up", args=dict(timeout_ms=100,
                            upstreams=[dict(addr=f"127.0.0.1:{up.getsockname()[1]}")])),
                       dict(type="cache", tag="store", args=dict(size=1024)),
                       sequence("main", "$store", dict(matches="has_resp", exec="accept"),
                                "$up")]
            expected = {}
            def check(client, addr):
                for i, (kind, body) in enumerate(cases):
                    name = b"\x04" + f"{i:04}".encode() + b"\x04test\0"
                    q = name + struct.pack("!HH", kind, qclass)
                    rr = struct.pack("!HHHIH", 0xc00c, kind, qclass, 120, len(body)) + body
                    for hit in (0, 1):
                        client.sendto(struct.pack("!6H", i*2+hit, 256, 1, 0, 0, 0) + q, addr)
                        if not hit or i in invalid:
                            req, peer = up.recvfrom(4096)
                            self.assertEqual(req[12:12+len(q)], q)
                            up.sendto(req[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + q + rr, peer)
                        self.assertEqual(select.select([client, up], [], [], 2)[0], [client], (i, hit))
                        r = client.recv(4096)
                        if i in invalid:
                            self.assertEqual(r, struct.pack("!6H", i*2+hit, 0x8182, 1, 0, 0, 0) + q)
                            continue
                        header = struct.pack("!6H", i*2+hit, 0x8180, 1, 1, 0, 0) + q
                        self.assertTrue(r.startswith(header))
                        pos = len(header)
                        owner = b"\xc0\x0c" if r[pos] == 192 else name
                        self.assertEqual(r[pos:pos+len(owner)], owner)
                        pos += len(owner)
                        code, cls, ttl, n = struct.unpack_from("!HHIH", r, pos)
                        self.assertEqual((code, cls, n), (kind, qclass, len(r)-pos-10))
                        self.assertTrue(0 < ttl <= 120)
                        data = r[pos+10:]
                        if expanded is not None:
                            self.assertEqual(data, expanded(body, name))
                        else:
                            self.assertEqual(data, body.ljust(n, b"\0"))
                        if binary == GO and not hit:
                            expected[i] = data
                        self.assertEqual(data, expected[i], (kind, body, hit))
            for binary in (GO, RUST):
                resolve(binary, plugins, [], exchange=check)

    @staticmethod
    def fixed_prefixes():
        # Width of each full header and all legal *nonempty* prefixes.
        # L32 can omit its locator. NID and L64 append eight zeroes.
        return {
            25: (4, (2, 3)), 29: (16, (1, 2, 3, 4, 8, 12)), 37: (5, (2, 4)),
            43: (4, (2, 3)), 44: (2, (1,)), 45: (3, (1, 2)), 48: (4, (2, 3)),
            50: (6, (1, 2, 4, 5)), 51: (5, (1, 2, 4)), 52: (3, (1, 2)), 53: (3, (1, 2)),
            55: (4, (1, 2)), 57: (4, (2, 3)), 59: (4, (2, 3)), 60: (4, (2, 3)),
            62: (6, (4,)), 63: (6, (4, 5)), 101: (4, ()), 102: (4, ()),
            104: (10, (2,)), 105: (6, (2,)), 106: (10, (2,)), 108: (6, ()), 109: (8, ()),
            260: (2, (1,)), 32768: (4, (2, 3)), 32769: (4, (2, 3)),
        }

    def test_fixed_short_responses(self):
        valid = []
        for kind, (_, ends) in self.fixed_prefixes().items():
            for n in ends:
                raw = bytes(range(1, n+1))
                if kind in (45, 50, 51, 55):
                    raw = bytes([kind != 55])+bytes(n-1)
                valid.append((kind, raw))
        # Nonzero length fields without the corresponding data, omitted
        # gateways, and a short ZONEMD digest exercise the log formatter.
        valid += [(63, b"\1\2\3\4\1\1"+bytes(n)) for n in (0, 1, 2, 48)]
        valid += [(45, bytes([1, t])+bytes(n)) for t in (0, 1, 2, 3, 7) for n in (0, 1)]
        valid += [(260, bytes([2, t])) for t in (0, 1, 2, 3, 7, 129, 130, 131)]
        valid += [(50, b"\1\0\0\1\1"), (51, b"\1\0\0\1\1"), (55, b"\1"),
                  (55, b"\1\2"), (55, b"\1\2\0\0")]
        self.compare_forwarded_fields(valid)
        self.compare_debug_print_records(valid)
        self.compare_short_budget(valid, (48,))

    def test_nsec3_length_boundaries(self):
        cases = []
        for salt in (b"", b"\xab", b"\xca\xfe", bytes(range(16))):
            base = b"\1\0\0\1"+bytes([len(salt)])+salt
            cases.append((51, base))
            for n in (0, 1, 20):
                head = base + bytes([n])
                cases.append((50, head))
                if n:
                    cases.append((50, head+bytes(range(n))))
                cases.append((50, head+bytes(range(n))+b"\0\1\x40"))
        self.compare_forwarded_fields(cases)
        self.compare_debug_print_records(cases)
        self.compare_short_budget(cases, (48,))
        # A missing length after the salt, an incomplete salt or next
        # owner and a partially read bitmap must all fail before caching.
        header = b"\1\0\0\1"
        bad = [(50, header + tail) for tail in (b"\1x", b"\2x", b"\0\2x", b"\0\0\0\1")]
        bad.extend((51, header + tail) for tail in (b"\2x", b"\1xy"))
        self.compare_forwarded_fields(bad, range(len(bad)))

    def test_fixed_incomplete_integers(self):
        cases = [(kind, bytes(n)) for kind, (size, ends) in self.fixed_prefixes().items()
                 for n in range(1, size) if n not in ends]
        cases += [(kind, bytes(self.fixed_prefixes()[kind][0]+1))
                  for kind in (29, 101, 102, 104, 105, 106, 108, 109)]
        self.compare_forwarded_fields(cases, range(len(cases)))

    @staticmethod
    def hip_rendezvous_cases():
        # The header may be the entire record. A nonempty payload must
        # include both the HIT and the public key before any server names.
        valid = [(55, b"\2\1\0\1"+tail) for tail in
                 (b"", b"xyz", b"xyz\0", b"xyz\1a\0", b"xyz\xc0\x0c", b"xyz\0\xc0\x0c")]
        valid += [(55, bytes(4)+tail) for tail in (b"\0", b"\xc0\x0c", b"\1a\0")]
        bad = [(55, b"\2\1\0\1"+tail) for tail in
               (b"x", b"xy", b"xyz\1", b"xyz\1a", b"xyz\x80", b"xyz\xc0")]
        bad += [(55, bytes(4)+tail) for tail in (b"\xc0\xff", b"\x80", b"\xc0")]
        return valid, bad

    @staticmethod
    def hip_pointer_chain(offset, count):
        # Each server is a pointer to the preceding root or pointer.
        body = bytearray(5)
        target = offset+4
        for _ in range(count):
            body.extend(struct.pack("!H", 0xc000 | target))
            target = offset+len(body)-2
        return bytes(body)

    def test_hip_rendezvous(self):
        valid, bad = self.hip_rendezvous_cases()
        # 12 header + 15 question + 12 RR header.
        valid.append((55, self.hip_pointer_chain(39, 126)))
        bad.append((55, self.hip_pointer_chain(39, 127)))
        def expanded(body, name):
            if body == valid[-1][1]:
                return bytes(5+126)
            return body[:-2]+name if body.endswith(b"\xc0\x0c") else body
        self.compare_forwarded_fields(valid, expanded=expanded)
        self.compare_forwarded_fields(bad, range(len(bad)))

    def test_hip_key_budget(self):
        self.compare_encoded_budget([(55, bytes(4))])

    def test_base64_udp_budget(self):
        signer = b"\0\1"+bytes(16)+b"\2ab\0"
        self.compare_encoded_budget([
            (24, signer), (46, signer), (25, bytes(4)), (37, bytes(5)),
            (45, b"\1\0\2"), (45, b"\1\1\2"+bytes(4)), (45, b"\1\2\2"+bytes(16)),
            (45, b"\1\3\2\2ab\0"), (48, bytes(4)), (49, b""), (57, bytes(4)),
            (60, bytes(4)), (61, b"")])

    def test_ipseckey_gateway_budget(self):
        self.compare_encoded_budget([(45, b"\1\7\2")])
        self.compare_encoded_budget([(45, b"\1\3\2\0")], 1)
        for chars, extra in [(b". '@;()\"\\", 1), (b"\0\x1f\x7f\xff", 3), (b"$A~", 0)]:
            self.compare_encoded_budget([(45, b"\1\3\2\1"+bytes([c])+b"\0") for c in chars], extra)

    def compare_encoded_budget(self, records, extra=0):
        # Go rounds the payload length up to a multiple of three
        # when reserving UDP space. The wire data remains unpadded.
        with socket.socket(type=socket.SOCK_DGRAM) as up:
            up.bind(("127.0.0.1", 0))
            up.settimeout(2)
            plugins = [sequence("main", f"forward 127.0.0.1:{up.getsockname()[1]}")]
            def check(client, addr):
                for kind, prefix in records:
                    for name in (b"\2ab\0", b"\3abc\0", b"\4abcd\0"):
                        q = name+struct.pack("!HH", kind, 1)
                        for opt in (b"", bytes.fromhex("0000290200000000000000")):
                            base = 12+len(q)+12+len(prefix)+(len(name) if kind == 55 else 0)+len(opt)
                            for n in range(512-base-extra-3, 512-base-extra+2):
                                body = prefix+bytes(n)
                                if kind == 55:
                                    body = struct.pack("!BBH", 0, 1, n)+bytes(n)+name
                                rr = struct.pack("!HHHIH", 0xc00c, kind, 1, 120, len(body))+body
                                client.sendto(struct.pack("!6H", n, 256, 1, 0, 0, bool(opt))+q+opt, addr)
                                req, peer = up.recvfrom(4096)
                                self.assertEqual(req[12:12+len(q)], q)
                                up.sendto(req[:2]+struct.pack("!5H", 0x8180, 1, 1, 0, 0)+q+rr, peer)
                                r = client.recv(4096)
                                fits = base+extra+((n+2)//3)*3 <= 512
                                header = struct.pack("!6H", n, 0x8180 if fits else 0x8380, 1, fits, 0, bool(opt))
                                tail = bytes.fromhex("00002904b0000000000000") if opt else b""
                                self.assertLessEqual(len(r), 512)
                                self.assertEqual(r[:12+len(q)], header+q, (binary, kind, base, n))
                                pos = 12+len(q)
                                if fits:
                                    owner, pos = self.read_wire_name(r, pos)
                                    self.assertEqual(owner, [name[1:-1]])
                                self.assertEqual(r[pos:], (rr[2:] if fits else b"")+tail, (binary, kind, base, n))
            for binary in (GO, RUST):
                resolve(binary, plugins, [], exchange=check)

    @staticmethod
    def gateway_cases():
        valid, bad = [], []
        for kind in (45, 260):
            for t in (0, 1, 2, 3, 7, 129, 130, 131):
                header = bytes([1, t])+(b"\2" if kind == 45 else b"")
                for tail in (b"", b"\1", b"\1A", b"\1A\0", bytes(4), bytes(16),
                             b"\xc0\x0c", b"\xc0\x0ckey"):
                    # The header alone is legal. With a payload the
                    # gateway must fit. Only IPSECKEY can have a key.
                    width = {1: 4, 2: 16}.get(t, 0)
                    if t == 3 and tail:
                        width = {0: 1, 1: 3, 192: 2}[tail[0]]
                    ok = not tail or (len(tail) >= width if kind == 45 else len(tail) == width)
                    (valid if ok else bad).append((kind, header+tail))
        return valid, bad

    def test_gateway_fields(self):
        valid, bad = self.gateway_cases()
        def expanded(body, name):
            if body[1] == 3:
                pos = 3 if body.startswith(b"\1\3\2") else 2
                if body[pos:pos+2] == b"\xc0\x0c":
                    return body[:pos]+name+body[pos+2:]
            return body
        self.compare_forwarded_fields(valid, expanded=expanded)
        self.compare_debug_print_records(valid)
        self.compare_forwarded_fields(bad, range(len(bad)))

    def test_amtrelay_gateway_budget(self):
        # Use enough answers for the root and escaped host length
        # estimates to affect the number that fit before the OPT.
        cases = [(260, b"\1\3"+host) for host in
                 (b"\0", b"\1.\0", b"\1\0\0", b"\1@\0", b"\3a b\0", b"\2ab\0")]
        self.compare_short_budget(cases, (1, 42))

    def test_short_additional_fields(self):
        # Preserve the original owner and next name when redirecting the
        # question. Compare the complete upstream packet except its ID.
        cases = []
        for kind, (_, ends) in self.fixed_prefixes().items():
            for n in ends:
                body = bytes(range(1, n+1))
                if kind in (45, 50, 51, 55):
                    body = bytes([kind != 55])+bytes(n-1)
                cases.append((kind, body))
        cases += [(k, b"\1x") for k in (13, 20, 27)] + [(27, b"\1x\1y")]
        cases += [(k, b"\0\1") for k in (15, 18, 21, 26, 33, 35, 36, 64, 65, 107)]
        cases += [(33, bytes(4)), (33, bytes(6))] + [(35, bytes(n)) for n in range(4, 8)]
        cases += [(kind, prefix+bm) for kind, prefix in (
            (30, b"\0"), (47, b"\0"), (30, b"\xc0\x0c"), (47, b"\xc0\x0c"),
            (62, bytes(6)), (50, b"\1\0\0\1\0\0"))
            for bm in (b"", b"\0\1\0", b"\0\2\x40\0", b"\0\1\x40")]
        cases += [(45, bytes([1, t])+bytes(n)) for t in (0, 1, 2, 3, 7) for n in (0, 1)]
        cases += [(50, b"\1\0\0\1\1"), (51, b"\1\0\0\1\1"), (55, b"\1"), (55, b"\1\2"),
                  (55, b"\1\2\0\0"), (37, bytes(5)), (55, b"\1\2\xff\xff")]
        cases += [(63, b"\1\2\3\4\1\1"+bytes(n)) for n in (0, 1, 2, 48)]
        cases += [(50, b"\1\0\0\1"+bytes([len(salt)])+salt+bytes([n]))
                  for salt in (b"", b"\xca\xfe") for n in (0, 1, 20)]
        cases += [(55, b"\2\1\0\1xyz"+t) for t in
                  (b"", b"\xc0\x0c", b"\1A\0\xc0\x0c", b"\0\xc0\x0c", b"\xc0\x0c\xc0\x0c")]
        cases += [(55, bytes(4)+t) for t in (b"\0", b"\xc0\x0c", b"\1a\0", b"\1a\0\xc0\x0c")]
        cases += [(k, prefix+t) for k, prefix in (
            (18, b"\0\1"), (21, b"\0\1"), (23, b""), (26, b"\0\1"),
            (36, b"\0\1"), (58, b""), (107, b"\0\1")) for t in (b"\xc0\x0c", b"\1a\0")]
        cases += [(k, prefix+t) for k, prefix in ((26, b"\0\1"), (58, b""))
                  for t in (b"\xc0\x0c\xc0\x0c", b"\1b\0\xc0\x0c", b"\xc0\x0c\1A\0")]
        cases.extend(self.gateway_cases()[0])
        name = b"\1a\0"
        fields = b"\0\1\0\1"
        target = b"\x04long\x04test\0"+fields
        def run(binary):
            rows = []
            with socket.socket(type=socket.SOCK_DGRAM) as up, tempfile.TemporaryDirectory() as tmp:
                up.bind(("127.0.0.1", 0))
                up.settimeout(2)
                log = Path(tmp)/"events.log"
                plugins = [dict(type="redirect", tag="alias", args=dict(rules=["a long.test"])),
                           sequence("main", "debug_print packet", "$alias",
                                    f"forward 127.0.0.1:{up.getsockname()[1]}")]
                def check(client, addr):
                    for opcode in (0, 4, 5):
                        flags = 256 | opcode << 11
                        reply_flags = 0x8183 if opcode == 0 else (opcode << 11) | 0x8083
                        for i, (kind, body) in enumerate(cases):
                            rr = struct.pack("!HHHIH", 0xc00c, kind, 1, 60, len(body))+body
                            client.sendto(struct.pack("!6H", i, flags, 1, 0, 0, 1)+name+fields+rr, addr)
                            p, peer = up.recvfrom(4096)
                            prefix = struct.pack("!5H", flags, 1, 0, 0, 2)+target+name+rr[2:10]
                            self.assertTrue(p[2:].startswith(prefix), (binary, opcode, kind, body))
                            if kind in (30, 47) and body.startswith(b"\xc0\x0c"):
                                self.assertTrue(p[4+len(prefix):].startswith(name))
                            reply = struct.pack("!5H", reply_flags, 1, 0, 0, 0)+target
                            up.sendto(p[:2]+reply, peer)
                            answer = client.recv(4096)
                            header = struct.pack("!6H", i, reply_flags, 1, 1, 0, 0)+name+fields
                            self.assertTrue(answer.startswith(header))
                            rows.append(p[2:])
                resolve(binary, plugins, [], exchange=check, log=log)
                events = [json.loads(s) for s in log.read_text().splitlines()]
                logs = [v["query"] for v in events if v["msg"] == "packet" and "query" in v]
                self.assertEqual(len(logs), 3*len(cases))
                return list(zip(rows, logs, strict=True))
        for i, (ref, actual) in enumerate(zip(run(GO), run(RUST), strict=True)):
            self.assertIn(";; ADDITIONAL SECTION:", ref[1])
            self.assertEqual(ref, actual, (i, cases[i % len(cases)]))

    def test_type_bitmap_windows(self):
        # DNS type windows encode a set. A window containing only zero
        # bits disappears, while internal zeroes before a set bit remain.
        headers = [(30, b"\0"), (47, b"\0"), (62, bytes(6)), (62, bytes(4)+b"\xff\xff"), (50, b"\1\0\0\1\0\0"),
                   (50, b"\1\0\0\1\1\xab\1\x17"), (50, b"\1\0\0\1\2\xca\xfe\x14"+bytes(range(20)))]
        bitmaps = [
            (b"\0\2\x40\0", b"\0\1\x40"), (b"\0\1\0", b""),
            (b"\0\1\x40\1\1\0", b"\0\1\x40"), (b"\0\1\0\2\2\x40\0", b"\2\1\x40"),
            (b"\1\x20\x01"+bytes(31), b"\1\1\x01"),
            (b"\1\3\0\0\x01\xff\3\x01\0\0", b"\1\3\0\0\x01\xff\1\x01"),
            (b"\0\1\x40", b"\0\1\x40"),
        ]
        expected = {(kind, prefix+raw): prefix+compact for kind, prefix in headers
                    for raw, compact in bitmaps}
        self.compare_short_budget(list(expected), (1, 16), expected)

    def test_invalid_bitmap_windows(self):
        cases = [(kind, prefix+bad)
                 for kind, prefix in [(30, b"\0"), (47, b"\0"), (50, bytes(6)), (62, bytes(6)), (62, bytes(4)+b"\xff\xff")]
                 for bad in (b"\0", b"\0\0", b"\0\2\x01", b"\0\x21"+bytes(33),
                             b"\1\1\x40\1\1\x40", b"\1\1\x40\0\1\x40")]
        self.compare_forwarded_fields(cases, range(len(cases)))

    def test_type_bitmap_pointers(self):
        # Shrinking the first record moves "real." one byte to the left.
        # The third record references its offset in the original message.
        with socket.socket(type=socket.SOCK_DGRAM) as up:
            up.bind(("127.0.0.1", 0))
            up.settimeout(2)
            plugins = [dict(type="cache", tag="store", args=dict(size=1024)),
                       sequence("main", "$store", dict(matches="has_resp", exec="accept"),
                                f"forward 127.0.0.1:{up.getsockname()[1]}")]
            def check(client, addr):
                for kind in (30, 47):
                    q = b"\x04test\0" + struct.pack("!HH", kind, 1)
                    def rr(body):
                        return struct.pack("!HHHIH", 0xc00c, kind, 1, 120, len(body)) + body
                    answers = rr(b"\0\0\2\x40\0") + rr(b"\4real\0") + rr(b"\xc0\x33\0\2\x40\0")
                    for i, opt in enumerate((b"", b"", bytes.fromhex("0000290200000000000000"))):
                        client.sendto(struct.pack("!6H", i, 256, 1, 0, 0, bool(opt)) + q + opt, addr)
                        if i == 0:
                            req, peer = up.recvfrom(4096)
                            self.assertEqual(req[12:12+len(q)], q)
                            up.sendto(req[:2] + struct.pack("!5H", 0x8180, 1, 3, 0, 0) + q + answers, peer)
                        self.assertEqual(select.select([client, up], [], [], 2)[0], [client])
                        r = client.recv(4096)
                        self.assertEqual(r[:22], struct.pack("!6H", i, 0x8180, 1, 3, 0, bool(opt)) + q)
                        pos = 22
                        for value in (b"\0\0\1\x40", b"\4real\0", b"\4real\0\0\1\x40"):
                            owner, pos = self.read_wire_name(r, pos)
                            self.assertEqual(owner, [b"test"])
                            code, cls, ttl, size = struct.unpack_from("!HHIH", r, pos)
                            self.assertEqual((code, cls), (kind, 1))
                            self.assertTrue(0 < ttl <= 120)
                            pos += 10
                            self.assertEqual(r[pos:pos+size], value)
                            pos += size
                        self.assertEqual(r[pos:], bytes.fromhex("00002904b0000000000000") if opt else b"")
            for binary in (GO, RUST):
                resolve(binary, plugins, [], exchange=check)

    def test_empty_forwarded_budget(self):
        samples = json.loads((Path(__file__).parent / "testdata" / "zone.json").read_text())
        records = [(int(k), b"") for k in samples if k not in ("24", "46")]
        self.compare_short_budget(records, (1, 48))

    def compare_short_budget(self, records, counts, expected=None):
        cases = [(name, kind, data, n, opt) for kind, data in records
                 for name in (b"\0", b"\x04test\0") for n in counts
                 for opt in (b"", bytes.fromhex("0000290200000000000000"))]
        def run(binary):
            rows = []
            with socket.socket(type=socket.SOCK_DGRAM) as up:
                up.bind(("127.0.0.1", 0))
                up.settimeout(2)
                plugins = [sequence("main", f"forward 127.0.0.1:{up.getsockname()[1]}")]
                def check(client, addr):
                    for i, (name, kind, data, count, opt) in enumerate(cases):
                        q = name + struct.pack("!HH", kind, 1)
                        rr = struct.pack("!HHHIH", 0xc00c, kind, 1, 120, len(data))+data
                        client.sendto(struct.pack("!6H", i, 256, 1, 0, 0, bool(opt)) + q + opt, addr)
                        p, peer = up.recvfrom(4096)
                        self.assertEqual(p[12:12+len(q)], q)
                        up.sendto(p[:2] + struct.pack("!5H", 0x8180, 1, count, 0, 0) + q + rr*count, peer)
                        r = client.recv(4096)
                        self.assertLessEqual(len(r), 512)
                        pos = 12 + len(q)
                        self.assertEqual(r[12:pos], q)
                        n = int.from_bytes(r[6:8], "big")
                        self.assertTrue(0 < n <= count)
                        flags = 0x8380 if n < count else 0x8180
                        self.assertEqual(r[:12], struct.pack("!6H", i, flags, 1, n, 0, bool(opt)))
                        sizes = set()
                        for _ in range(n):
                            owner = b"\xc0\x0c" if r[pos] == 192 else name
                            self.assertEqual(r[pos:pos+len(owner)], owner)
                            pos += len(owner)
                            code, cls, ttl, size = struct.unpack_from("!HHIH", r, pos)
                            self.assertEqual((code, cls, ttl), (kind, 1, 120))
                            pos += 10
                            value = data.ljust(size, b"\0") if expected is None else expected[kind, data]
                            self.assertEqual(r[pos:pos+size], value)
                            sizes.add(size)
                            pos += size
                        self.assertEqual(r[pos:], bytes.fromhex("00002904b0000000000000") if opt else b"")
                        self.assertEqual(len(sizes), 1)
                        rows.append((n, sizes.pop()))
                resolve(binary, plugins, [], exchange=check)
            return rows
        for case, go, rust in zip(cases, run(GO), run(RUST), strict=True):
            self.assertEqual(go, rust, case)

    def test_empty_additional_debug(self):
        samples = json.loads((Path(__file__).parent / "testdata" / "zone.json").read_text())
        cases = [(int(kind), cls) for kind in samples if kind != "24" for cls in (1, 254, 255)]
        cases.extend((1, cls) for cls in (0, 2, 3, 4, 65001))
        cases.extend((kind, cls) for kind in (11, 22, 38, 40, 54) for cls in (1, 254, 255))
        def exchange(client, addr):
            for kind, cls in cases:
                header = struct.pack("!6H", kind, 256, 1, 0, 0, 1)
                question = bytes.fromhex("0161000001") + struct.pack("!H", cls)
                rr = struct.pack("!HHHIH", 0xc00c, kind, cls, 60, 0)
                client.sendto(header + question + rr, addr)
                reply = client.recv(4096)
                self.assertEqual(reply[:8], struct.pack("!4H", kind, 0x8183, 1, 0))
        def run(binary):
            with tempfile.TemporaryDirectory() as folder:
                log = Path(folder) / "debug.log"
                plugins = [sequence("main", "debug_print packet", "reject 3")]
                resolve(binary, plugins, [], exchange=exchange, log=log)
                events = [json.loads(s) for s in log.read_text().splitlines()]
                queries = [v["query"] for v in events if v["msg"] == "packet" and "query" in v]
                self.assertEqual(len(queries), len(cases))
                return queries
        for case, expected, actual in zip(cases, run(GO), run(RUST)):
            with self.subTest(case=case):
                self.assertIn(";; ADDITIONAL SECTION:", expected)
                self.assertEqual(expected, actual)

    def test_additional_inventory(self):
        # Generate RDATA through the reference service. Keep the same owner
        # and offsets until redirect. The SIG fixture covers the A record
        # set. Omit SIG from empty cases as they lack a covered type.
        samples = json.loads((Path(__file__).parent / "testdata" / "zone.json").read_text())
        self.assertTrue(samples["24"].startswith("SIG A "))
        rules = [f"$ORIGIN zone.test.\ninventory.example. 60 IN {body}" for body in samples.values()]
        original = b"\x09inventory\x07example\0"
        records = {}
        def collect(client, addr):
            for key in samples:
                kind = int(key)
                q = original + struct.pack("!HH", kind, 1)
                client.sendto(struct.pack("!6H", kind, 256, 1, 0, 0, 0) + q, addr)
                reply = client.recv(4096)
                header = struct.pack("!6H", kind, 0x8180, 1, 1, 0, 0) + q
                self.assertTrue(reply.startswith(header), kind)
                rr = reply[len(header):]
                owner = b"\xc0\x0c" if rr.startswith(b"\xc0\x0c") else original
                self.assertTrue(rr.startswith(owner))
                data = rr[len(owner):]
                self.assertEqual(data[:10], struct.pack("!HHIH", kind, 1, 60, len(data)-10))
                records[kind] = data
        resolve(GO, [dict(type="arbitrary", tag="zone", args=dict(rules=rules)),
                     sequence("main", "$zone")], [], exchange=collect)
        with socket.socket(type=socket.SOCK_DGRAM) as upstream:
            upstream.bind(("127.0.0.1", 0))
            upstream.settimeout(2)
            plugins = [dict(type="redirect", tag="alias", args=dict(rules=["inventory.example x.org"])),
                       sequence("main", "$alias", f"forward 127.0.0.1:{upstream.getsockname()[1]}")]
            fields = bytes.fromhex("00010001")
            target = b"\x01x\x03org\0" + fields
            opt = bytes.fromhex("00002904b0000000000000")
            # Compare the packed form of empty records against the live
            # Go server. Class IN, NONE and ANY can use the same RR type.
            packed = {}
            def exchange(client, addr):
                for opcode in (0, 4, 5):
                    flags = 256 | opcode << 11
                    reply_flags = 0x8183 if opcode == 0 else (opcode << 11) | 0x8083
                    cases = [(kind, rr, None) for kind, rr in records.items()]
                    cases.extend((kind, struct.pack("!HHIH", kind, cls, 60, 0), cls)
                                 for cls in (1, 254, 255) for kind in records if kind != 24)
                    for kind, rr, empty_class in cases:
                        header = struct.pack("!6H", kind, flags, 1, 0, 0, 1)
                        client.sendto(header + original + fields + b"\xc0\x0c" + rr, addr)
                        try:
                            packet, peer = upstream.recvfrom(4096)
                        except socket.timeout:
                            self.fail((binary, opcode, kind, "not forwarded"))
                        prefix = struct.pack("!5H", flags, 1, 0, 0, 2) + target + original
                        if empty_class is not None:
                            key = opcode, kind, empty_class
                            if binary == GO:
                                data = packet[2+len(prefix):-len(opt)]
                                self.assertEqual(data[:8], rr[:8], key)
                                self.assertEqual(data[8:], struct.pack("!H", len(data)-10)
                                                 + bytes(len(data)-10), key)
                                packed[key] = data
                            rr = packed[key]
                        self.assertEqual(packet[2:], prefix + rr + opt,
                                         (binary, opcode, kind, empty_class))
                        upstream.sendto(packet[:2] + struct.pack("!5H", reply_flags, 1, 0, 0, 0) + target, peer)
                        answer = client.recv(4096)
                        self.assertTrue(answer.startswith(struct.pack("!6H", kind, reply_flags, 1, 1, 0, 0)
                                                          + original + fields), (binary, opcode, kind))
            for binary in GO, RUST:
                resolve(binary, plugins, [], exchange=exchange)

    def test_single_question_opcodes(self):
        with socket.socket(type=socket.SOCK_DGRAM) as upstream:
            upstream.bind(("127.0.0.1", 0))
            upstream.settimeout(2)
            def exchange(client, addr):
                for opcode in range(16):
                    flags = (opcode << 11) | 0x110
                    query = struct.pack("!6H", 42, flags, 1, 0, 0, 0) + bytes.fromhex("01610000010001")
                    client.sendto(query, addr)
                    expected = (opcode << 11) | 0x8083
                    if forward:
                        packet, peer = upstream.recvfrom(2048)
                        self.assertEqual(packet[2:4], query[2:4])
                        upstream.sendto(packet[:2] + struct.pack("!H", expected) + packet[4:], peer)
                    elif opcode == 0:
                        expected |= 0x110
                    self.assertEqual(client.recv(2048),
                                     query[:2] + struct.pack("!H", expected) + query[4:])
            for binary in (GO, RUST):
                for forward in (False, True):
                    action = f"forward 127.0.0.1:{upstream.getsockname()[1]}" if forward else "reject 3"
                    with self.subTest(binary=binary, forward=forward):
                        resolve(binary, [sequence("main", action)], [], exchange=exchange)

    def test_opcode_address_state_isolation(self):
        plugins = [
            dict(type="reverse_lookup", tag="names", args=dict(ttl=30, size=1024)),
            dict(type="hosts", tag="h", args=dict(entries=[
                "a 192.0.2.1 2001:db8::1", "b 192.0.2.2 2001:db8::2"])),
            sequence("main", "$names", "prefer_ipv4", "$h"),
        ]
        def exchange(client, addr):
            for name, opcode, qtype, count in [
                (b"a", 4, 1, 1), (b"a", 4, 28, 1),
                (b"b", 0, 1, 1), (b"b", 0, 28, 0), (b"b", 4, 28, 1)
            ]:
                flags = opcode << 11
                question = b"\x01" + name + struct.pack("!BHH", 0, qtype, 1)
                client.sendto(struct.pack("!6H", 42, flags, 1, 0, 0, 0) + question, addr)
                response = client.recv(2048)
                self.assertEqual(struct.unpack("!HHH", response[2:8]), (flags | 0x8080, 1, count))
        def api(port):
            for ip, expected in [("192.0.2.1", b""), ("192.0.2.2", b"b."),
                                 ("2001:db8::1", b""), ("2001:db8::2", b"")]:
                conn = HTTPConnection("127.0.0.1", port, timeout=2)
                try:
                    conn.request("GET", "/plugins/names/?ip=" + ip)
                    response = conn.getresponse()
                    self.assertEqual(response.status, 200)
                    self.assertEqual(response.read(), expected)
                finally:
                    conn.close()
        resolve(RUST, plugins, [], exchange=exchange, after=api)

        # The AAAA probe inherits the mark, so only a leaked positive A
        # result from NOTIFY could suppress this ordinary AAAA response.
        def warm(client, addr):
            client.sendto(struct.pack("!6H", 42, 4 << 11, 1, 0, 0, 0)
                          + bytes.fromhex("01610000010001"), addr)
            self.assertEqual(client.recv(2048)[6:8], b"\0\1")
        rules = sequence("main", dict(matches="qtype 28", exec="mark 1"), "prefer_ipv4",
                         dict(matches="!mark 1", exec="black_hole 192.0.2.1"),
                         dict(matches="mark 1", exec="black_hole 2001:db8::1"))
        result = resolve(RUST, [rules], [("a", 28)], exchange=warm)
        self.assertEqual(result[0][2:4], (1, 0))

    def test_response_reserved_bit(self):
        # The Z bit comes from the response, independently of the request.
        question = b"\x04test\0\0\1\0\1"
        address = b"\xc0\0\2\1"
        for writer, reader in [(GO, RUST), (RUST, GO), (RUST, RUST)]:
            with self.subTest(writer=writer, reader=reader), tempfile.TemporaryDirectory() as folder, \
                    socket.socket(type=socket.SOCK_DGRAM) as up:
                up.bind(("127.0.0.1", 0))
                up.settimeout(2)
                path = Path(folder) / "cache.dump"
                log = Path(folder) / "query.log"
                def plugins(action):
                    return [dict(type="cache", tag="store", args=dict(size=1024, dump_file=str(path))),
                            dict(type="redirect", tag="rewrite", args=dict(rules=["alias test"])),
                            sequence("main", "$rewrite", "$store",
                                     dict(matches="!has_resp", exec=action), "debug_print packet")]
                def check(client, addr, cold):
                    for seq, name in enumerate((b"\x04test", b"\x05alias", b"\x04test")):
                        q = name + question[5:]
                        client.sendto(struct.pack("!6H", seq, 0x100, 1, 0, 0, 0) + q, addr)
                        if cold and seq == 0:
                            req, peer = up.recvfrom(4096)
                            self.assertEqual(req[12:22], question)
                            header = struct.pack("!5H", 0x81c0, 1, 1, 0, 0)
                            up.sendto(req[:2]+header+question+struct.pack("!HHHIH", 0xc00c, 1, 1, 120, 4)+address, peer)
                        reply = client.recv(4096)
                        self.assertEqual(reply[:12], struct.pack("!6H", seq, 0x81c0, 1, 1+(seq==1), 0, 0))
                        self.assertEqual(reply[12:12+len(q)], q)
                        self.assertEqual(reply[-4:], address)
                    self.assertFalse(select.select([up], [], [], .02)[0])
                resolve(writer, plugins(f"forward 127.0.0.1:{up.getsockname()[1]}"), [],
                        exchange=lambda *args: check(*args, True), dump_path=path, log=log)
                events = [json.loads(line) for line in log.read_bytes().splitlines()]
                responses = [e["response"] for e in events if e.get("msg") == "packet" and "response" in e]
                self.assertEqual(len(responses), 3)
                for text in responses:
                    self.assertIn(";; flags: qr rd ra z;", text)
                resolve(reader, plugins("reject 5"), [], exchange=lambda *args: check(*args, False))

    def test_single_question_section_filter(self):
        # The Go entry handler drops prerequisite and update records
        # before running the rule sequence, even for opcode UPDATE.
        question = b"\x04test\0\0\6\0\1"
        rr = struct.pack("!HHHIH", 0xc00c, 1, 1, 60, 4) + b"\xc0\0\2\1"
        for binary in (GO, RUST):
            def check(client, addr):
                for op in (0, 4, 5):
                    flags = op << 11
                    for i, (an, ns, ar) in enumerate(((1,0,0), (0,1,0), (1,1,0), (0,0,2))):
                        header = struct.pack("!6H", i, flags, 1, an, ns, ar)
                        client.sendto(header + question + rr*(an+ns+ar), addr)
                    for ar in (0, 1):
                        header = struct.pack("!6H", 100+ar, flags, 1, 0, 0, ar)
                        client.sendto(header + question + rr*ar, addr)
                        self.assertEqual(client.recv(512),
                                         struct.pack("!6H", 100+ar, flags | 0x8083, 1, 0, 0, 0)+question)
                self.assertFalse(select.select([client], [], [], .1)[0])
            resolve(binary, [sequence("main", "reject 3")], [], exchange=check)

    def test_extended_rcode_record_packing(self):
        from itertools import product
        # Exercise all 12-bit response codes. A custom option is added
        # after the temporary OPT used for estimating record sizes.
        q = b"\x04test\0\0\xff\0\1"
        custom = struct.pack("!HH", 65001, 3) + b"opt"
        def run(binary):
            rows = []
            with socket.socket(type=socket.SOCK_DGRAM) as up:
                up.bind(("127.0.0.1", 0))
                up.settimeout(2)
                plugins = [sequence("main", "forward_edns0opt 65001", f"forward 127.0.0.1:{up.getsockname()[1]}")]
                def check(client, addr):
                    for high, low in product(range(256), range(16)):
                        seq = (high << 4) | low
                        count = 42 if low & 1 else 1
                        do = 0x8000 if low & 2 else 0
                        extra = custom if low & 4 else b""
                        kind, body, padding = (256, b"\0\1", 2) if low & 8 else (20, b"\1x", 1)
                        def opt(size, code):
                            return struct.pack("!BHHIH", 0, 41, size, (code << 24) | do, len(extra)) + extra
                        client.sendto(struct.pack("!6H", seq, 256, 1, 0, 0, 1) + q + opt(512, 0), addr)
                        req, peer = up.recvfrom(4096)
                        self.assertEqual(req[12:22], q)
                        header = struct.pack("!5H", 0x81c0 | low, 1, count, 0, 1)
                        rr = struct.pack("!HHHIH", 0xc00c, kind, 1, 120, len(body)) + body
                        up.sendto(req[:2]+header+q+rr*count+opt(1200, high), peer)
                        r = client.recv(4096)
                        kept = int.from_bytes(r[6:8], "big")
                        self.assertTrue(0 < kept <= count)
                        self.assertLessEqual(len(r), 512)
                        flags = (0x83c0 if kept < count else 0x81c0) | low
                        self.assertEqual(r[:22], struct.pack("!6H", seq, flags, 1, kept, 0, 1) + q)
                        expected = struct.pack("!HHIH", kind, 1, 120, len(body)+padding) + body + bytes(padding)
                        pos = 22
                        for _ in range(kept):
                            name, pos = self.read_wire_name(r, pos)
                            self.assertEqual(name, [b"test"])
                            self.assertEqual(r[pos:pos+len(expected)], expected, (binary, seq))
                            pos += len(expected)
                        self.assertEqual(r[pos:], opt(1200, high), (binary, seq))
                        rows.append(kept)
                resolve(binary, plugins, [], exchange=check)
            return rows
        self.assertEqual(run(GO), run(RUST))

    def test_response_opcode_packing(self):
        # A TCP upstream can return TC without triggering a transport
        # retry. Retain its flag, even when all records fit downstream.
        from contextlib import ExitStack
        from itertools import product
        records = [
            (1, b"\xc0\0\2\1", b"\xc0\0\2\1"),
            (6, b"", bytes(20)),
            (20, b"\x01x", b"\x01x\0"),
            (44, b"\x01", b"\x01\0"),
            (256, b"\0\1\0\2\\097", b"\0\1\0\2a"),
            (50, bytes.fromhex("01000000000000024000"), bytes.fromhex("010000000000000140")),
        ]
        def run(binary):
            rows = []
            with socket.socket() as up:
                up.bind(("127.0.0.1", 0))
                up.listen()
                up.settimeout(3)
                plugins = [sequence("main", f"forward tcp://127.0.0.1:{up.getsockname()[1]}")]
                def exchange(client, addr):
                    with ExitStack() as active:
                        stream = None
                        cases = product(range(16), (0, 0x40, 0x200, 0x240), records, (1, 42))
                        for opcode, flags, (kind, raw, expected), count in cases:
                            seq = len(rows)
                            question = b"\x04test\0" + struct.pack("!HH", kind, 1)
                            qflags = 0x100 | opcode << 11
                            client.sendto(struct.pack("!6H", seq, qflags, 1, 0, 0, 0)+question, addr)
                            length = stream.read(2) if stream else None
                            if not length:
                                active.close()
                                conn = active.enter_context(up.accept()[0])
                                conn.settimeout(2)
                                stream = active.enter_context(conn.makefile("rb"))
                                length = stream.read(2)
                            req = stream.read(struct.unpack("!H", length)[0])
                            self.assertEqual(req[2:4], struct.pack("!H", qflags))
                            self.assertEqual(req[12:22], question)
                            hdr = req[:2] + struct.pack("!5H", qflags | 0x8000 | flags, 1, count, 0, 0)
                            rr = struct.pack("!HHHIH", 0xc00c, kind, 1, 120, len(raw)) + raw
                            answer = hdr + question + rr*count
                            conn.sendall(struct.pack("!H", len(answer)) + answer)
                            r = client.recv(4096)
                            self.assertLessEqual(len(r), 512)
                            kept = int.from_bytes(r[6:8], "big")
                            self.assertTrue(0 < kept <= count, (binary, seq, r[:12]))
                            mask = qflags | 0x8080 | flags | (0x200 if kept < count else 0)
                            self.assertEqual(r[:22], struct.pack("!6H", seq, mask, 1, kept, 0, 0)+question)
                            pos = 22
                            for _ in range(kept):
                                owner, pos = self.read_wire_name(r, pos)
                                self.assertEqual(owner, [b"test"])
                                body = struct.pack("!HHIH", kind, 1, 120, len(expected)) + expected
                                self.assertEqual(r[pos:pos+len(body)], body, (binary, seq))
                                pos += len(body)
                            self.assertEqual(pos, len(r))
                            rows.append(kept)
                resolve(binary, plugins, [], exchange=exchange)
            return rows
        self.assertEqual(run(GO), run(RUST))

    def test_query_flags_and_edns_version(self):
        question = bytes.fromhex("04636173650000010001")
        cases = [(0x100, 0, 1, 0), (0x110, 3, 2, 0x8000),
                 (0x170, 0, 255, 0xffff), (0x7ff, 0, 0, 0x4000)]
        with socket.socket(type=socket.SOCK_DGRAM) as upstream:
            upstream.bind(("127.0.0.1", 0))
            upstream.settimeout(2)
            def opt(size, extended, version, bits):
                return struct.pack("!BHHBBHH", 0, 41, size, extended, version, bits, 0)
            def exchange(client, addr):
                for i, (flags, ext, version, bits) in enumerate(cases):
                    query = struct.pack("!6H", i, flags, 1, 0, 0, 1) + question
                    client.sendto(query + opt(1400, ext, version, bits), addr)
                    normalized = opt(1200, 0, 0, bits & 0x8000)
                    if forward:
                        sent, peer = upstream.recvfrom(4096)
                        self.assertEqual(sent[2:], query[2:] + opt(1200, ext, 0, bits & 0x8000))
                        response = struct.pack("!5H", 0x8183, 1, 0, 0, 1) + question + normalized
                        upstream.sendto(sent[:2] + response, peer)
                    else:
                        response = struct.pack("!5H", 0x8083 | (flags & 0x110), 1, 0, 0, 1)
                        response += question + normalized
                    self.assertEqual(client.recv(4096), query[:2] + response)
            for binary in (GO, RUST):
                for forward in (False, True):
                    action = f"forward 127.0.0.1:{upstream.getsockname()[1]}" if forward else "reject 3"
                    with self.subTest(binary=binary, forward=forward):
                        resolve(binary, [sequence("main", action)], [], exchange=exchange)

    def test_edns_option_roundtrip_and_debug(self):
        def option(code, data):
            return struct.pack("!HH", code, len(data)) + data

        def opt(body):
            return bytes.fromhex("00002904d000000000") + struct.pack("!H", len(body)) + body

        groups = [
            [(1, struct.pack("!HHHQI", 1, 2, 3, 0x0102030405060708, 99) + b"pad"),
             (2, struct.pack("!II", 5, 0)), (2, struct.pack("!II", 6, 7)), (3, b"abc"),
             (4, b"sip:me@example.com"), (8, bytes.fromhex("0002300020010db800aa")),
             (9, b""), (9, struct.pack("!I", 890) + b"pad"), (10, b"12345678"),
             (11, b""), (11, b"\x00\x00"), (11, b"\x00\x05"), (11, b"\xff\xff"),
             (12, b"\xaa\xbb"), (18, b"\x03log\x04test\0"), (19, b"\x02\xfahello"),
             (18, b"\0"), (18, b"\x03a;b\0"), (8, bytes.fromhex("0002800000000000000000000000ffffc0000201")),
             (100, b"abc"), (65535, b"")],
            [(code, bytes(range(256))) for code in (5, 6, 7)],
            [(15, struct.pack("!H", code) + b"test") for code in [*range(32), 65535]],
        ]
        with tempfile.TemporaryDirectory() as folder, socket.socket(type=socket.SOCK_DGRAM) as upstream:
            upstream.bind(("127.0.0.1", 0))
            upstream.settimeout(2)
            codes = sorted({code for group in groups for code, _ in group})
            plugins = [
                dict(type="forward", tag="up", args=dict(upstreams=[
                    dict(addr="127.0.0.1:%d" % upstream.getsockname()[1])])),
                sequence("main", "forward_edns0opt " + " ".join(map(str, codes)), "debug_print query", "$up"),
            ]
            def run(binary):
                log = Path(folder) / ("go.log" if binary == GO else "rust.log")
                packets = []
                def exchange(client, addr):
                    question = b"\x04test\0\0\x01\0\x01"
                    for i, group in enumerate(groups):
                        body = b"".join(option(*pair) for pair in group)
                        packet = struct.pack("!6H", 21+i, 256, 1, 0, 0, 1) + question + opt(body)
                        client.sendto(packet, addr)
                        data, peer = upstream.recvfrom(4096)
                        reply = data[:2] + struct.pack("!5H", 0x8180, 1, 0, 0, 1)
                        upstream.sendto(reply + question + opt(body), peer)
                        response = client.recv(4096)
                        self.assertEqual(response[:4], packet[:2] + b"\x81\x80")
                        for direction in (data, response):
                            payload = direction[12 + len(question) + 11:]
                            self.assertTrue(payload)
                            packets.append(payload)
                resolve(binary, plugins, [], log=log, exchange=exchange)
                events = [json.loads(line) for line in log.read_text().splitlines()]
                texts = [v["query"] for v in events if v["msg"] == "query" and "query" in v]
                self.assertEqual(len(texts), len(groups))
                return packets, texts
            ref, logs = run(GO)
            packets, texts = run(RUST)
            self.assertIn(";; OPT PSEUDOSECTION:", logs[0])
            self.assertIn("; EDE: 3 (Stale Answer)", logs[2])
            for i, expected in enumerate(ref):
                with self.subTest(packet=i):
                    self.assertEqual(packets[i], expected)
            for i, expected in enumerate(logs):
                with self.subTest(log=i):
                    self.assertEqual(texts[i], expected)

    def test_edns_rules(self):
        ecs = bytes.fromhex("0008000700011800c00002")
        scope = bytes.fromhex("0008000700011810c00002")
        local = bytes.fromhex("fde90003616263")
        other = bytes.fromhex("fdea000164")
        options = local + other + local + ecs
        with socket.socket(type=socket.SOCK_DGRAM) as upstream:
            upstream.bind(("127.0.0.1", 0))
            upstream.settimeout(2)
            target = dict(type="forward", tag="up", args=dict(
                upstreams=[dict(addr="127.0.0.1:%d" % upstream.getsockname()[1])]))
            for args, steps, sent, expected in [
                ({}, ["forward_edns0opt 65001"], local + local, local + local),
                (dict(forward=True, preset="10.0.0.1"), ["$ecs"], ecs, scope),
                (dict(forward=True), ["$ecs", "forward_edns0opt 65001"],
                 ecs + local + local, local + local + scope),
                (dict(mask4=25, preset="192.0.2.200"), ["$ecs", "$ecs"],
                 bytes.fromhex("0008000800011900c0000280"), b""),
                (dict(send=True, preset=""), ["$ecs"], bytes.fromhex("00080007000118007f0000"), b""),
                ({}, ["ecs 2001:db8:aa::1/64 192.0.2.2"],
                 bytes.fromhex("0008000a0002300020010db800aa"), b""),
            ]:
                plugins = [target, dict(type="ecs_handler", tag="ecs", args=args),
                           sequence("main", *steps, "$up")]
                def exchange(client, addr):
                    def opt(body):
                        return bytes.fromhex("00002904b000000000") + struct.pack("!H", len(body)) + body
                    question = b"\x04test\0\0\x01\0\x01"
                    client.sendto(struct.pack("!6H", 72, 256, 1, 0, 0, 1) + question + opt(options), addr)
                    data, peer = upstream.recvfrom(4096)
                    self.assertEqual(data[12+len(question)+11:], sent)
                    reply = data[:2] + struct.pack("!5H", 0x8180, 1, 0, 0, 1)
                    upstream.sendto(reply + question + opt(local + scope + other + local), peer)
                    data = client.recv(4096)
                    self.assertEqual(data[3] & 15, 0)
                    self.assertEqual(data[12+len(question)+11:], expected)
                for binary in (GO, RUST):
                    with self.subTest(binary=binary, args=args, steps=steps):
                        resolve(binary, plugins, [], exchange=exchange)

    def test_prefer_address_family(self):
        for family, preferred, other, only in [
            ("prefer_ipv4", 1, 28, "2001:db8::1"),
            ("prefer_ipv6", 28, 1, "192.0.2.5"),
        ]:
            with self.subTest(family=family):
                results = self.compare([
                    dict(type="hosts", tag="h", args=dict(entries=[
                        "dual.test 192.0.2.1 2001:db8::1", "single.test " + only,
                        "warm.test 192.0.2.2 2001:db8::2"])),
                    sequence("select", family, "return"),
                    sequence("main", "jump select", "$h", dict(matches="!has_resp", exec="reject 3")),
                ], [("dual.test", other), ("single.test", other), ("dual.test", preferred),
                    ("warm.test", preferred), ("warm.test", other), ("other.test", 16)])
                self.assertEqual([r[2:4] for r in results],
                                 [(0, 1), (1, 0), (1, 0), (1, 0), (0, 1), (0, 0)])
                self.assertEqual(results[-1][0] & 15, 3)

    def test_prefer_redirect_case(self):
        results = self.compare([
            dict(type="redirect", tag="alias", args=dict(rules=[
                r"src1.test D\101st.local", r"src2.test d\101st.local"])),
            sequence("main", dict(matches="qname src1.test", exec="mark 1"),
                     "$alias", "prefer_ipv4",
                     dict(matches="mark 1", exec="black_hole 192.0.2.1"),
                     "black_hole 2001:db8::2"),
        ], [("src1.test", 1), ("src2.test", 28)])
        self.assertEqual([r[2] for r in results], [2, 2])

    def test_prefer_branch_context(self):
        results = self.compare([
            sequence("child", "prefer_ipv6", dict(matches="qtype 1", exec="mark 1"),
                     dict(matches="qtype 28", exec="mark 2"),
                     dict(matches="qname dual.test", exec="black_hole 192.0.2.1 2001:db8::1"),
                     dict(matches="!has_resp", exec="black_hole 192.0.2.2")),
            sequence("main", "$child", dict(matches="mark 2", exec="reject 1"),
                     dict(matches="mark 1", exec="reject 3")),
        ], [("dual.test", 1), ("single.test", 1)])
        self.assertEqual([r[0] & 15 for r in results], [0, 3])
        self.assertEqual(results[0][2:4], (0, 1))

    def test_fallback_response_selection(self):
        # No answer, an explicit SERVFAIL and an execution error are distinct.
        for primary, secondary, standby, expected in [
            (["mark 9"], ["reject 3"], False, 3),
            (["reject 2"], ["reject 3"], False, 2),
            (["mark 9"], ["mark 9"], True, 2),
            (["sleep 120", "reject 1"], ["reject 3"], False, 3),
            (["sleep 60", "reject 1"], ["sleep 180", "reject 3"], False, 1),
            (["sleep 5", "reject 1"], ["reject 3"], True, 1),
            (["sleep 120", "reject 1"], ["reject 3"], True, 3),
            (["mark 9"], ["reject 3"], True, 3),
        ]:
            with self.subTest(primary=primary, secondary=secondary, standby=standby):
                result = self.compare([
                    sequence("p", *primary), sequence("s", *secondary),
                    dict(type="fallback", tag="choose", args=dict(
                        primary="p", secondary="s", threshold=30, always_standby=standby)),
                    sequence("main", "$choose"),
                ])
                self.assertEqual(result[0][0] & 15, expected)

    @unittest.skipUnless(sys.maxsize > 2**32, "64-bit Go int and uint")
    def test_plugin_duration_overflow(self):
        # A signed nanosecond duration can change sign during multiplication.
        # Exercise plugin and quick setup, including the fallback race, and
        # independently verify the whole-millisecond value in the status API.
        for duration, threshold, displayed, expected in [
            (9_223_372_036_855, 9_223_372_036_855, 500, 1),
            (-18_446_744_073_510, -18_446_744_073_670, 39, 3),
            ("18446744073709551615", 18_446_744_073_750, 40, 1),
            (180, 18_446_744_073_710, 0, 3),
        ]:
            for inline in [False, True]:
                if inline and isinstance(duration, str):
                    continue
                plugins = [] if inline else [dict(type="sleep", tag="delay", args=dict(duration=duration))]
                wait = f"sleep {duration}" if inline else "$delay"
                plugins.extend([
                    sequence("p", wait, "reject 1"), sequence("s", "reject 3"),
                    dict(type="fallback", tag="choose", args=dict(
                        primary="p", secondary="s", threshold=threshold)),
                    sequence("main", "$choose"),
                ])
                def graph(port):
                    conn = HTTPConnection("127.0.0.1", port, timeout=2)
                    try:
                        conn.request("GET", "/status/graph")
                        response = conn.getresponse()
                        self.assertEqual(response.status, 200)
                        settings = json.load(response)["plugins"]["choose"]["fallback"]
                        self.assertEqual(settings["thresholdMs"], displayed)
                    finally:
                        conn.close()
                for binary in (GO, RUST):
                    with self.subTest(binary=binary, duration=duration, inline=inline):
                        result = resolve(binary, plugins, [("test", 1)], after=graph,
                                         api_options=dict(status=True, status_details=True))
                        self.assertEqual(result[0][0] & 15, expected)

    def test_mark_sets_and_branch_isolation(self):
        evens = "mark " + " ".join(map(str, range(0, 8192, 2)))
        odds = "mark " + " ".join(map(str, range(1, 8192, 2)))
        # Primary finishes without an answer. Neither its new marks nor
        # the secondary's additions should be visible to the caller.
        result = self.compare([
            sequence("p", "mark 3 5 7 9 11"),
            sequence("s", dict(matches=odds, exec="reject 1"),
                     "mark 8193 8193", dict(matches=["mark 0", "mark 8193",
                     "mark 4294967295", "mark 8190"], exec="reject 3")),
            dict(type="fallback", tag="choose", args=dict(primary="p", secondary="s")),
            sequence("extend", "mark 0 4294967295 0", "return"),
            sequence("main", "mark", evens, "jump extend", "$choose",
                     dict(matches="mark", exec="reject 1"),
                     dict(matches="mark 8193", exec="reject 1"),
                     dict(matches=odds, exec="reject 1"),
                     dict(matches=["mark 4294967295", "rcode 3"], exec="reject 5")),
        ])
        self.assertEqual(result[0][0] & 15, 5)

        # Prefer passes the original branch's set only for a nonblocked query.
        result = self.compare([
            sequence("child", "prefer_ipv6", dict(matches="qtype 1", exec="mark 1"),
                     dict(matches="qtype 28", exec="mark 3"),
                     dict(matches="qname dual.test", exec="black_hole 192.0.2.1 2001:db8::1"),
                     dict(matches="!has_resp", exec="black_hole 192.0.2.2")),
            sequence("main", evens, "$child", dict(matches="mark 3", exec="reject 1"),
                     dict(matches="!mark 8190", exec="reject 1"),
                     dict(matches=odds, exec="reject 3")),
        ], [("dual.test", 1), ("single.test", 1), ("dual.test", 1)])
        self.assertEqual([r[0] & 15 for r in result], [0, 3, 0])

    def test_nested_fallback_keeps_marks_local(self):
        result = self.compare([
            sequence("empty", "mark 10"),
            dict(type="fallback", tag="failed", args=dict(primary="empty", secondary="empty")),
            sequence("secondary", "mark 7", dict(matches="mark 4", exec="reject 3")),
            dict(type="fallback", tag="choose", args=dict(primary="failed", secondary="secondary")),
            sequence("main", "mark 4", "$choose", dict(matches="mark 7", exec="reject 1"),
                     dict(matches=["mark 4", "rcode 3"], exec="reject 5")),
        ])
        self.assertEqual(result[0][0] & 15, 5)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux netfilter")
    def test_netfilter_inline(self):
        # The actions see no answer or no matching address family. Do not
        # write to any host firewall set, even when running CI as root.
        self.compare([sequence("main", "ipset first,inet,24", "nftset inet,table,dns,ipv4_addr,0",
                               "black_hole 192.0.2.1", "ipset second,inet6,48",
                               "nftset ip6,table,dns6,ipv6_addr,64")])
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "test.yaml"
            for valid, rule in [(True, "ipset first,inet,24 second,inet6,64"),
                                (True, "nftset ip,t,v4,ipv4_addr,32 ip6,t,v6,ipv6_addr,128"),
                                (True, "ipset ,inet,24"), (True, "ipset first,inet,-0"),
                                (True, "ipset first,inet,33 second,inet6,-1"),
                                (True, "ipset " + "a"*32 + ",inet,24"),
                                (True, "ipset " + "a"*33 + ",inet,24"),
                                (True, "nftset inet,t,v4,ipv4_addr,-0"),
                                (False, "ipset first,inet,bad"),
                                (False, "ipset first,inet,9223372036854775808"),
                                (False, "ipset first,bad,1"), (False, "nftset"),
                                (False, "nftset inet,t,v4,ipv4_addr,33")]:
                plugins = [sequence("main", rule), dict(type="udp_server", args=dict(entry="main", listen="127.0.0.1:5353"))]
                path.write_text(json.dumps(dict(plugins=plugins)))
                for binary in [GO, RUST]:
                    result = subprocess.run([binary, "config", "check", "-c", path],
                                            cwd=folder, env=ENV, capture_output=True, timeout=5)
                    self.assertEqual(result.returncode == 0, valid, (binary, rule, result.stderr))

    def test_cli_version(self):
        # Build both programs with the same version, or neither with a stamp.
        reference = subprocess.check_output([GO, "version"], env=ENV, timeout=5)
        self.assertTrue(reference.endswith(b"\n"))
        for binary in (GO, RUST):
            for args in [(), ("extra",), ("--help=false",), ("--", "-h")]:
                with self.subTest(binary=binary, args=args):
                    proc = subprocess.run([binary, "version", *args], timeout=5, capture_output=True,
                                          env=dict(ENV, MOSDNS_BUILD_VERSION="runtime override"))
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertEqual(proc.stdout, reference)
                    self.assertEqual(proc.stderr, b"")

    def test_cli_inventory(self):
        # Check every public command path, synopsis and option spelling.
        def inventory(binary, synopses):
            todo = [()]
            catalog = {}
            while todo:
                path = todo.pop()
                output = subprocess.check_output([binary, *path, "--help"], text=True,
                                                 timeout=5, env=ENV)
                usage = output.split("Usage:\n  ", 1)[1].splitlines()[0]
                self.assertIn("-h, --help[=true|false]", output)
                self.assertNotIn("--as-service", output)
                section = ""
                flags = set()
                for line in output.splitlines():
                    if line and not line.startswith(" "):
                        section = line.strip()
                    if not line.startswith("  ") or not line.strip():
                        continue
                    if section in ("Available Commands:", "Commands:"):
                        name = line.split()[0]
                        if name != "help":
                            todo.append((*path, name))
                    elif section in ("Flags:", "Options:"):
                        match = re.match(r"^\s+(?:(-\w),\s+)?(--[\w-]+)", line)
                        if match and match[2] != "--help":
                            flags.add((match[1] or "", match[2]))
                catalog[path] = flags
                synopses[path] = usage.partition(' ')[2]
            return catalog
        usage, synopses = {}, {}
        expected = inventory(GO, usage)
        self.assertEqual(len(expected) - 1, 22)
        self.assertEqual(sum(map(len, expected.values())), 12)
        self.assertEqual(inventory(RUST, synopses), expected)
        self.assertEqual(sorted(synopses.items()), sorted(usage.items()))

    def test_cli_help_completion(self):
        for binary in (GO,RUST):
            def run(*args):
                proc = subprocess.run([binary, *args], capture_output=True, timeout=4, env=ENV)
                self.assertEqual(proc.returncode, 0, (binary, args, proc.stderr))
                return proc.stdout.decode()
            topic = run("help", "help")
            self.assertEqual(topic, run("help", "--help"))
            self.assertNotIn("Available Commands:", topic)
            self.assertIn("help [command] [flags]", topic)
            self.assertIn("  idle-timeout Probe server", run("help", "probe"))
            help_text = run("--help")
            for command in ("start", "config", "service", "completion", "probe", "version"):
                self.assertIn(command, help_text)
            for command in ("install","status","start","restart","stop","uninstall"):
                self.assertIn(command, run("help","service"))
            self.assertIn("--dir", run("service","install","--help"))
            for shell in ("bash","zsh","fish","powershell"):
                topic = run("help", "completion", shell)
                self.assertEqual(topic, run("completion", shell, "--help"))
                setup = {"bash": "source <(", "zsh": "compinit", "fish": " | source",
                         "powershell": " | Out-String | Invoke-Expression"}
                self.assertIn(setup[shell], topic)
                self.assertIn(f"completion {shell}", topic)
                for args in [(), ("--no-descriptions",)]:
                    script = run("completion", shell, *args)
                    self.assertIn("__completeNoDesc" if args else "__complete", script)
                    if binary == RUST:
                        self.assertNotIn("@REQUEST@", script)
                        if not args:
                            self.assertNotIn("__completeNoDesc", script)
                    self.assertIn("mosdns", script)
                    if shell in ("bash","zsh") and shutil.which(shell):
                        subprocess.run([shell, "-n"], input=script, text=True, check=True, timeout=3)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.yaml"
            path.write_text("plugins: []")
            invalid = subprocess.run([RUST, "config", "check", "-c", path, "--unknown"],
                                     env=ENV, capture_output=True, timeout=3)
            self.assertNotEqual(invalid.returncode, 0)

    def test_cli_cobra_protocol(self):
        # Existing Cobra shell scripts use these hidden commands even when the
        # installed executable has since been replaced with the Rust build.
        env = dict(ENV, MOSDNS_COMPLETION_DESCRIPTIONS="", COBRA_COMPLETION_DESCRIPTIONS="")
        def query(binary, mode, args, **settings):
            proc = subprocess.run([binary, mode, *args], env=dict(env, **settings),
                                  capture_output=True, text=True, timeout=4)
            self.assertEqual(proc.returncode, 0, (binary, mode, args, proc.stderr))
            *entries, directive = proc.stdout.splitlines()
            self.assertIn(directive, (":0", ":4"))
            expected = "NoFileComp" if directive == ":4" else "Default"
            self.assertEqual(proc.stderr.splitlines()[-1],
                             "Completion ended with directive: ShellCompDirective" + expected)
            if binary == RUST:
                self.assertNotIn("secret-input", proc.stderr + proc.stdout)
            # The Rust worker model and available config formats have their
            # own help text. Check description presence for every candidate.
            def normalize(entry):
                name, _, text = entry.partition("\t")
                return name, bool(text) if name in ("--cpu", "gen", "conv") else text
            return list(map(normalize, entries)), directive

        for mode in ("__complete", "__completeNoDesc"):
            for binary in (GO, RUST):
                proc = subprocess.run([binary, mode], capture_output=True, timeout=4, env=env)
                self.assertNotEqual(proc.returncode, 0)
                self.assertFalse(proc.stdout)
            for words in ["", "s", "unknown", "-", "--", "- -", "- --", "help ", "help config c", "help start ",
                          "help unknown ", "help service -", "help -- config ", "help config -- check ",
                          "help -- config --help=c", "completion bash -- --no-descriptions=",
                          "start --help -c ", "start -h --cpu ", "start -h -c -",
                          "-c a config check -", "config -c a check -", "--cpu 3 start -",
                          "-i foo config conv -", "config --in=foo conv ", "-h config check -",
                          "completion ", "completion invalid ", "completion - ", "completion -- file -",
                          "completion -- --help=", "completion -- --help=b", "completion -- b",
                          "completion --bad ", "completion --=b", "completion -- --=b", "- --=--",
                          "completion --bad=b", "help --=c", "-- --h=", "start -h --h=",
                          "config conv -i --=c", "completion bash ", "completion fish -",
                          "completion bash --no-descriptions=1 -", "probe ", "probe pipeline ",
                          "service ", "service install -", "service install -c a --", "config ",
                          "config --", "config invalid ", "config check -", "config conv ",
                          "config conv -", "config conv --h", "config conv --in ",
                          "config conv -i a ", "config conv -ia -", "config conv -ia ", "config conv --in=a --",
                          "config conv -i a -o b -", "config conv -- -", "config conv --out=",
                          "start ", "start -", "start -c", "start -c -", "start -c a -",
                          "start -d -- -", "start --help --unknown=", "start --dir=a -", "start --as-service -", "start --cpu=3 --",
                          "start --cpu secret-input -", "start --bad=secret-input ",
                          "start -h ", "start --help=false -", "start -- -", "unknown -"]:
                with self.subTest(mode=mode, words=words):
                    args = words.split(" ")
                    self.assertEqual(query(GO, mode, args), query(RUST, mode, args))
            for local, global_ in [("", "0"), ("t", "0"), ("false", "1"), ("invalid", "0")]:
                settings = dict(MOSDNS_COMPLETION_DESCRIPTIONS=local,
                                COBRA_COMPLETION_DESCRIPTIONS=global_)
                self.assertEqual(query(GO, mode, [""], **settings),
                                 query(RUST, mode, [""], **settings))
            with tempfile.TemporaryDirectory() as folder:
                output = Path(folder) / "unused.yaml"
                query(RUST, mode, ["config", "gen", output, ""])
                self.assertFalse(output.exists())

    def test_cli_check_output(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.yaml"
            path.write_text("plugins: []")
            for workers in ("1", "0", "300", "invalid"):
                for binary in (GO, RUST):
                    with self.subTest(workers=workers, binary=binary):
                        proc = subprocess.run([binary, "config", "check", "-c", path],
                                              env=dict(ENV, MOSDNS_WORKERS=workers), cwd=folder,
                                              capture_output=True, timeout=4)
                        self.assertEqual((proc.returncode, proc.stdout, proc.stderr),
                                         (0, b"configuration OK\n", b""))
            # Worker limits still apply when actually starting the runtime.
            for workers in ("0", "300", "invalid"):
                proc = subprocess.run([RUST, "start", "-c", path], env=dict(ENV, MOSDNS_WORKERS=workers),
                                      cwd=folder, capture_output=True, timeout=4)
                self.assertNotEqual(proc.returncode, 0)

    def test_cli_config_diagnostics(self):
        with tempfile.TemporaryDirectory() as folder:
            rust = Path(folder) / "mosdns"
            rust.symlink_to(RUST)
            def run(binary, words):
                proc = subprocess.run([binary, *words.split()], cwd=folder, env=ENV,
                                      capture_output=True, timeout=4)
                self.assertEqual(proc.returncode, 1)
                self.assertEqual(proc.stdout, b"")
                text, count = re.subn(rb"(?m)^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3} \[FATAL\] ",
                                      b"[FATAL] ", proc.stderr)
                self.assertEqual(count, 1, proc.stderr)
                return text

            for words in [
                "config gen", "config gen one two", "config gen -- one two", "config gen -h=false",
                "config gen --help=0 a b c", "config conv", "config conv -i a", "config conv -o b",
                "config conv --in=a", "config conv --out=b", "config conv -o b -o c", "config conv -i a -i b",
                "config conv -h=0 -i --help", "config conv --in --", "-i a config conv", "--out=b config conv",
                "config conv -i=", "config conv --in=", "config conv --in", "config conv --out",
                "config conv -i", "config conv -o", "config conv -hi", "config conv --help -i",
                "config conv -i a -o", "config conv --out=b --in", "config check -c",
                "config check --config", "config check --help -c", "config check -hhc",
            ]:
                with self.subTest(words=words):
                    self.assertEqual(run(GO, words), run(rust, words))
            self.assertEqual(list(Path(folder).iterdir()), [rust])

    def test_cli_go_option_order_and_help(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "config.yaml").write_text("plugins: [")
            for name in ("-ok.yaml", "--ok.yaml", "-h=ok.yaml"):
                (root / name).write_text("plugins: []")
            for binary in (GO, RUST):
                def run(*args, ok=True):
                    proc = subprocess.run([binary, *args], env=ENV, cwd=root, timeout=4,
                                          capture_output=True, text=True)
                    self.assertEqual(proc.returncode == 0, ok, (binary, args, proc.stderr))
                    return proc.stdout + proc.stderr
                for args in [
                    ["config", "check", "-c", "-ok.yaml"],
                    ["config", "check", "--config", "--ok.yaml"],
                    ["config", "check", "-c", "-h=ok.yaml"],
                    ["config", "-c", "-ok.yaml", "check"],
                    ["--config=-ok.yaml", "config", "check"],
                    ["-c", "-ok.yaml", "config", "check"],
                    ["-c", "bad", "config", "check", "--config", "-ok.yaml"],
                    ["config", "check", "-h", "-h=false", "-c", "-ok.yaml"],
                    ["config", "check", "--help=0", "-c", "-ok.yaml"],
                ]:
                    with self.subTest(binary=binary, args=args):
                        self.assertIn("configuration OK", run(*args))
                for value in ("1", "t", "T", "TRUE", "True", "true"):
                    for flag in ("--help=", "-h="):
                        self.assertIn("--in", run("config", "conv", flag + value))
                        self.assertIn("--cpu", run("start", flag + value))
                for value in ("0", "f", "F", "FALSE", "False", "false"):
                    for flag in ("--help=", "-h="):
                        self.assertIn("configuration OK", run("config", "check",
                                                              flag + value, "-c", "-ok.yaml"))
                        run("config", "conv", flag + value, ok=False)
                for args in [["--help=invalid"], ["-h=invalid"], ["-hF"], ["-h", "--unknown"],
                             ["--help", "-c"], ["-h", "-h=false", "-c", "missing.yaml"]]:
                    run("config", "check", *args, ok=False)
                for args in [["help", "--", "config"], ["help", "config", "bad"],
                             ["config", "unknown"], ["help", "--help=0", "config"]]:
                    self.assertIn("conv", run(*args))
                unknown = subprocess.run([binary, "help", "unknown"], env=ENV, cwd=root,
                                         capture_output=True, text=True, timeout=4)
                self.assertEqual(unknown.returncode, 0)
                self.assertEqual(unknown.stdout, "")
                self.assertIn("Unknown help topic", unknown.stderr)
                self.assertIn("config", unknown.stderr)
                self.assertIn("help", run("help", "--help"))
                run("help", "--unknown", ok=False)
                run("version", "extra")
                run("unknown", "--help", ok=False)
                run("--help", "config", "check", ok=False)
                run("--", "config")
                run("config", "conv", "--in", "-ok.yaml", "-o", "--result.json")
                result = root / "--result.json"
                self.assertEqual(json.loads(result.read_text()), {"plugins": []})
                result.unlink()
                (root / "config.yaml").write_text("plugins: []")
                run("config", "check", "-c=", ok=False)
                for group in ("-hc", "-hhc"):
                    run("config", "check", group + "=", "-h=0", ok=False)
                    self.assertIn("configuration OK", run("config", "check", group, "-c=",
                                                          "-c", "config.yaml", "-h=0"))
                self.assertIn("configuration OK", run("config", "check", "--config="))
                (root / "config.yaml").write_text("plugins: [")

    def test_cli_scalar_flags(self):
        for binary in (GO, RUST):
            def run(*args, ok=True):
                proc = subprocess.run([binary, *args], capture_output=True, timeout=4, env=ENV)
                self.assertEqual(proc.returncode == 0, ok, (binary, args, proc.stderr))
                return proc.stdout
            for values in [("true", "True", "TRUE", "t", "T", "1"),
                           ("false", "False", "FALSE", "f", "F", "0")]:
                expected = run("completion", "fish", "--no-descriptions=" + values[0])
                for text in values:
                    self.assertEqual(run("completion", "fish", "--no-descriptions=" + text), expected)
                    run("start", "--as-service=" + text, "--help")
            for text in ("yes", "off", "TrUe", "2", ""):
                run("completion", "fish", "--no-descriptions=" + text, ok=False)
                run("start", "--as-service=" + text, "--help", ok=False)
            for text in ("1_0", "010", "0o10", "0b1_0", "0X_10", "-0x10", "+2", str(sys.maxsize)):
                run("start", "--cpu", text, "--help")
            for text in ("", "08", "1__0", "0x", "-+1", "0b-1", str(sys.maxsize + 1)):
                run("start", "--cpu=" + text, "--help", ok=False)

    @unittest.skipUnless(shutil.which("bash"), "requires bash")
    def test_cli_installed_name(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            alias, native, other = [root / name for name in ("mosdns", "mosdns-rust", "custom build")]
            for exe in (alias, native, other):
                exe.symlink_to(RUST)
            for shell in ("bash", "fish", "powershell", "zsh"):
                for flag in ([], ["--no-descriptions"]):
                    def script(exe):
                        return subprocess.check_output([exe, "completion", shell, *flag],
                                                       text=True, timeout=5, env=ENV)
                    with self.subTest(shell=shell, flag=flag):
                        default = script(native)
                        self.assertEqual(script(other), default)
                        self.assertIn("mosdns-rust", default)
                        self.assertEqual(script(alias), default.replace("mosdns-rust", "mosdns")
                                         .replace("mosdns_rust", "mosdns"))
                        self.assertNotRegex(default, r"@[A-Z]+@")
            for exe, name in [(alias, "mosdns"), (native, "mosdns-rust"), (other, "mosdns-rust")]:
                for args in [("config", "conv"), ("help", "--unknown")]:
                    result = subprocess.run([exe, *args], cwd=root, capture_output=True,
                                            timeout=5, text=True, env=ENV)
                    self.assertNotEqual(result.returncode, 0)
                    if args == ("config", "conv"):
                        self.assertIn(f"Usage:\n  {name} config conv -i input_cfg -o output_cfg\n", result.stderr)
                    else:
                        self.assertIn(f"Usage: {name} ", result.stderr)
            # Load both Bash completions together, just as in a shared profile.
            env = dict(ENV, PATH=folder + os.pathsep + ENV["PATH"])
            env.pop("BASH_ENV", None)
            subprocess.run(["bash", "--noprofile", "--norc", "-c", """
                source <(mosdns completion bash) || exit 1
                source <(mosdns-rust completion bash) || exit 2
                for cmd in mosdns mosdns-rust; do
                    spec=$(complete -p "$cmd") || exit 3
                    fn=${spec#* -F }
                    fn=${fn%% *}
                    [[ $fn != "${last-}" ]] || exit 4
                    last=$fn
                    COMP_WORDS=("$cmd" ser)
                    COMP_CWORD=1 COMP_LINE="$cmd ser" COMP_TYPE=9
                    "$fn" "$cmd" ser "$cmd" || exit 5
                    [[ ${COMPREPLY[*]} == service ]] || exit 6
                done
            """], cwd=root, timeout=5, check=True, env=env)

    @unittest.skipUnless(shutil.which("bash"), "requires bash")
    def test_bash_completions(self):
        # Exercise Bash's registered function directly. No user profiles or
        # system-wide bash-completion package are needed for these words.
        command = r"""
            source ./completion.bash || exit 1
            spec=$(complete -p mosdns-rust) || exit 2
            fn=${spec#* -F }
            fn=${fn%% *}
            declare -F "$fn" >/dev/null || exit 3
            COLUMNS=180
            COMP_CWORD=$1 COMP_TYPE=$2
            local_prefix=$3
            shift 3
            COMP_WORDS=(mosdns-rust "$@")
            "$fn" mosdns-rust "$local_prefix" "${COMP_WORDS[COMP_CWORD-1]}"
            printf '%s\n' "${COMPREPLY[@]}"
        """
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "mosdns-rust").symlink_to(RUST)
            env = dict(ENV, PATH=folder + os.pathsep + ENV["PATH"],
                       MOSDNS_COMPLETION_DESCRIPTIONS="", COBRA_COMPLETION_DESCRIPTIONS="")
            env.pop("BASH_ENV", None)
            for flags in [[], ["--no-descriptions"]]:
                script = subprocess.check_output([root / "mosdns-rust", "completion", "bash", *flags],
                                                 env=env, timeout=5)
                (root / "completion.bash").write_bytes(script)
                for words in [("",), ("s",), ("config", "ch"), ("service", "install", "-c", "a b", "-"),
                              ("config", "conv", ""), ("config", "conv", "-i", "one", "-"),
                              ("start", "--cpu=2", "--"), ("help", "config", ""),
                              ("start", "--help", "-"), ("completion", "bash", "--"),
                              ("config", "gen", "unused.yaml", "")]:
                    with self.subTest(words=words, flags=flags):
                        mode = "__completeNoDesc" if flags else "__complete"
                        entries = subprocess.check_output([GO, mode, *words], env=env, cwd=folder,
                                                          text=True, stderr=subprocess.PIPE, timeout=5).splitlines()[:-1]
                        expected = [(e.partition("\t")[0], len(entries) > 1 and "\t" in e) for e in entries]
                        # Include text both within and after the word at the cursor.
                        prefix = words[-1]
                        actual = list(words)
                        if prefix:
                            actual[-1] += "ignored"
                        if words[:2] == ("start", "--cpu=2"):
                            actual[1:2] = ["--cpu", "=", "2"]
                        line = "mosdns-rust " + " ".join(words)
                        for kind in ([9, 37, 42] if words == ("s",) else [9]):
                            out = subprocess.check_output(
                                ["bash", "--noprofile", "--norc", "-c", command, "test",
                                 str(len(actual)), str(kind), prefix, *actual, "ignored"],
                                env=dict(env, COMP_LINE=line + "ignored ignored"),
                                text=True, cwd=folder, timeout=5)
                            got = [(e.partition(" ")[0], "  (" in e) for e in out.splitlines() if e]
                            self.assertEqual(got, [(name, desc and kind == 9) for name, desc in expected])
            self.assertFalse((root / "unused.yaml").exists())

    def test_fish_and_powershell_completions(self):
        fish, pwsh = shutil.which("fish"), shutil.which("pwsh")
        if not (fish or pwsh):
            self.skipTest("requires fish or pwsh")
        with tempfile.TemporaryDirectory() as folder:
            cases = [("mosdns", GO, GO), ("mosdns-rust", RUST, RUST),
                     ("mosdns", GO, RUST), ("mosdns", RUST, RUST)]
            for index, (name, binary, installed) in enumerate(cases):
                # Also load an existing Go script with Rust installed as mosdns.
                bindir = Path(folder) / str(index)
                bindir.mkdir()
                (bindir / name).symlink_to(installed)
                env = dict(ENV, PATH=str(bindir) + os.pathsep + ENV["PATH"], TEST_CMD=name,
                           POWERSHELL_TELEMETRY_OPTOUT="1", POWERSHELL_UPDATECHECK="Off")
                for shell, program in [("fish", fish), ("powershell", pwsh)]:
                    if not program:
                        continue
                    # Load the actual generated completions with user profiles
                    # disabled. Cobra resolves candidates by invoking the CLI.
                    if shell == "fish":
                        # Also support relocatable Fish installations.
                        env["FISH_FUNCTIONS"] = str(Path(program).resolve().parents[1]
                                                    / "share/fish/functions")
                        script = Path(folder) / "completion.fish"
                        command = [program, "--no-config", "-c", """
                            if test -d "$FISH_FUNCTIONS"
                                set -p fish_function_path "$FISH_FUNCTIONS"
                            end
                            source ./completion.fish; or exit 1
                            complete -C "$TEST_CMD ser"
                            complete -C "$TEST_CMD config ch"
                            complete -C "$TEST_CMD start --c"
                            echo NEXT
                            complete -C "$TEST_CMD config conv -i sample.yaml --"
                            echo NEXT
                            complete -C "$TEST_CMD start --cpu=2 --c"
                            complete -C "$TEST_CMD completion --=b"
                            complete -C "$TEST_CMD help -- --help=ser"
                        """]
                    else:
                        script = Path(folder) / "completion.ps1"
                        command = [program, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", """
                            $ErrorActionPreference = 'Stop'
                            Set-StrictMode -Version Latest
                            . ./completion.ps1
                            foreach ($suffix in ' ser',' config ch',' start --c',
                                     ' config conv -i sample.yaml --', ' start --cpu=2 --c',
                                     ' completion --=b', ' help -- --help=ser') {
                                if ($suffix -in ' config conv -i sample.yaml --',' start --cpu=2 --c') { 'NEXT' }
                                $line = $env:TEST_CMD + $suffix
                                $matches = [System.Management.Automation.CommandCompletion]::CompleteInput(
                                    ($line + 'xyz'), $line.Length, $null)
                                foreach ($item in $matches.CompletionMatches) {
                                    $item.CompletionText.Trim() + [char]9 + $item.ToolTip.Trim()
                                }
                            }
                        """]
                    for flags in [[], ["--no-descriptions"]]:
                        with self.subTest(name=name, shell=shell, flags=flags, installed=installed):
                            script.write_bytes(subprocess.check_output(
                                [binary if installed != binary else bindir / name, "completion", shell, *flags],
                                env=env, timeout=4))
                            proc = subprocess.run(command, capture_output=True, text=True,
                                                  env=env, cwd=folder, timeout=15)
                            self.assertEqual(proc.returncode, 0, proc.stderr)
                            lines = [line for line in proc.stdout.splitlines() if line.strip()]
                            results = [line.split()[0] for line in lines]
                            self.assertEqual(results[:2], ["service", "check"], (proc.stdout, proc.stderr))
                            # PowerShell requires a tooltip even with descriptions disabled.
                            description = lines[0].partition("\t")[2].strip()
                            self.assertEqual(description in ("", "service"), bool(flags), lines[0])
                            split = results.index("NEXT")
                            self.assertCountEqual(results[2:split], ["--config", "--cpu"])
                            self.assertEqual(results[split:], ["NEXT", "--out", "NEXT", "--config",
                                                               "--=bash", "--help=service"])

    def test_listener_field_presence(self):
        # A null value can supply a default only for a supported field.
        with tempfile.TemporaryDirectory() as folder:
            cert, key = self.quic_certificate(folder)
            listeners = {
                "udp_server": (dict(entry="main"), ("entries", "src_ip_header", "idle_timeout", "cert", "key")),
                "tcp_server": (dict(entry="main", cert=None, key=None, idle_timeout=None),
                               ("entries", "Src_IP_Header")),
                "quic_server": (dict(entry="main", cert=str(cert), key=str(key), idle_timeout=None),
                                ("entries", "src_ip_header")),
                "http_server": (dict(entries=[dict(path="/", exec="main")], src_ip_header=None,
                                     cert=None, key=None, idle_timeout=None), ("entry",)),
            }
            for extension in ("json", "yaml"):
                path = Path(folder) / ("listener." + extension)
                for kind, (base, invalid) in listeners.items():
                    for field in (None, *invalid, "unknown"):
                        args = dict(base, listen=None)
                        if field:
                            args[field] = None
                        path.write_text(json.dumps(dict(plugins=[
                            sequence("main", "reject 3"), dict(type=kind, args=args)])))
                        for binary in (GO, RUST):
                            with self.subTest(ext=extension, kind=kind, field=field, binary=binary):
                                p = subprocess.run([binary, "config", "check", "-c", path],
                                                   env=ENV, capture_output=True, timeout=5)
                                self.assertEqual(p.returncode, int(field is not None), (p.stdout, p.stderr))

    def test_weak_config_types(self):
        plugins = [
            dict(type="sleep", tag="wait", args=dict(Duration="0x1")),
            dict(type="domain_set", tag="sites", args=dict(
                exps="full:local.test", auto_reload="FALSE", manual_reload=0)),
            dict(type="hosts", tag="h", args=dict(entries="local.test 192.0.2.91")),
            dict(type="cache", tag="store", args=dict(size="0o20", nxdomain_ttl="30")),
            dict(type="rate_limiter", tag="limit", args=dict(qps="3.5", burst="4")),
            dict(type="forward", tag="unused", args=dict(
                timeout_ms="1_500", retries="1", health_check=dict(enabled="0"),
                upstreams=dict(addr="tcp://127.0.0.1:1", enable_pipeline="True",
                               idle_timeout="30", dial_addr="127.0.0.1"))),
            dict(type="sequence", tag="local", args=dict(matches="qname $sites", exec="$h")),
            sequence("main", "$wait", "$store", "$local", dict(matches="!has_resp", exec="reject 3"))]
        results = self.compare(plugins, [("local.test", 1), ("other.test", 1)])
        self.assertEqual(results[0][-1][1], socket.inet_aton("192.0.2.91"))
        self.assertEqual(results[1][0] & 15, 3)
        with tempfile.TemporaryDirectory() as folder:
            for extension in ("json", "yaml"):
                path = Path(folder) / ("weak." + extension)
                for extra, ok in [
                    ({}, True),
                    (dict(type="sequence", args=[dict(matches=None, exec="reject")]), True),
                    (dict(type="forward", args=dict(health_check=dict(enabled=None),
                         upstreams=[dict(addr="127.0.0.1:1", dial_addr=None, idle_timeout=None)])), True),
                    (dict(type="forward", args=dict(upstreams=[
                        dict(addr="tcp://127.0.0.1:53", idle_timeout=-1),
                        dict(addr="tls://resolver.test", idle_timeout="-2")])), True),
                    (dict(type="hosts", args=dict(entries=None)), True),
                    (dict(type="cache", args=dict(size=-1, dump_interval="-1", dump_file=None)), True),
                    (dict(type="cache", args=dict(size="-1", dump_interval=-1)), True),
                    (dict(type="cache", args=dict(nxdomain_ttl=-1)), False),
                    (dict(type="cache", args=dict(servfail_ttl=-1)), False),
                    (dict(type="cache", args=dict(unknown=None)), False),
                    (dict(type="udp_server", args=dict(entry="main", listen=None)), True),
                    (dict(type="tcp_server", args=dict(entry="main", idle_timeout="-1")), True),
                    (dict(type="sleep", args=dict(duration=None)), True),
                    (dict(type="sleep", args=dict(duration=-1)), True),
                    (dict(type="sleep", args=dict(duration="-1")), False),
                    (dict(type="sleep", args=dict(duration="+1")), False),
                    (dict(type="sleep", args=dict(duration="-0")), False),
                    (dict(type="rate_limiter", args=dict(qps="1_000.5")), True),
                    (dict(type="rate_limiter", args=dict(qps="0x1.8p1")), True),
                    (dict(type="rate_limiter", args=dict(qps="+0X_1.00000000000008P+0")), True),
                    (dict(type="rate_limiter", args=dict(qps="0x1.8p-1074")), True),
                    (dict(type="rate_limiter", args=dict(qps="0x1p-1075")), True),
                    (dict(type="rate_limiter", args=dict(qps="0x1.fffffffffffff8p1023")), False),
                    (dict(type="rate_limiter", args=dict(qps="0x1p_1")), False),
                    (dict(type="rate_limiter", args=dict(qps="1__0")), False),
                    (dict(type="sleep", args=dict(duration="08")), False),
                    (dict(type="sleep", args=dict(duration="0x-2")), False),
                    (dict(type="sleep", args=dict(duratio="10")), False),
                    (dict(type="domain_set", args=dict(auto_reload="on")), False),
                ]:
                    path.write_text(json.dumps(dict(
                        log=dict(production="0", sampling=dict(initial="20", enabled="T")),
                        api=dict(status="true", status_details="f"),
                        plugins=plugins + ([extra] if extra else []))))
                    for binary in (GO, RUST):
                        p = subprocess.run([binary, "config", "check", "-c", path],
                                           env=ENV, capture_output=True, timeout=5)
                        self.assertEqual(p.returncode == 0, ok, (binary, extra, p.stdout, p.stderr))

    def test_weak_defaults_at_runtime(self):
        network = dict(bootstrap=None, socks5=None, bind_to_device=None)
        up = dict(tag=None, addr="127.0.0.1:1", **network)
        plugins = [
            dict(type="forward", args=dict(strategy=None, health_check=dict(domain=None),
                                           upstreams=[up], **network)),
            dict(type="cache", tag="store", args=dict(size="-1", dump_file=None, dump_interval=-1)),
            dict(type="sleep", tag="wait", args=dict(duration=-1)),
            sequence("main", "$wait", "$store", dict(matches="has_resp", exec="black_hole 192.0.2.11"),
                     dict(matches="has_resp", exec="accept"), "cache -1", "black_hole 192.0.2.10")]
        for binary in (GO, RUST):
            results = resolve(binary, plugins, [("test", 1), ("test", 1)])
            self.assertEqual([r[-1][-1] for r in results], [socket.inet_aton(f"192.0.2.{n}") for n in (10, 11)])
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "config.json"
                for interval, ok in [(False, True), (True, False)]:
                    log = dict(file=None, format=None, level=None, buffer=dict(flush_interval=interval))
                    path.write_text(json.dumps(dict(api=dict(http=None), log=log, plugins=plugins)))
                    proc = subprocess.run([binary, "config", "check", "-c", path],
                                          env=ENV, capture_output=True, timeout=5)
                    self.assertEqual(proc.returncode == 0, ok, (binary, interval, proc.stderr))

    def test_dotenv_configuration(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            env = dict(ENV)
            env.pop("MOSDNS_DOT_TEST", None)
            def config(binary, *args, ok=True):
                result = subprocess.run([binary, "config", *args], cwd=root, env=env,
                                        capture_output=True, timeout=5)
                self.assertEqual(result.returncode == 0, ok, (args, binary, result.stderr))
            def converted(source, ext):
                result = []
                for idx, binary in enumerate((GO, RUST)):
                    out = root / f"output{idx}.{ext}"
                    config(binary, "conv", "-i", source, "-o", out)
                    result.append(json.loads(out.read_bytes()) if ext == "json" else out.read_bytes())
                    if binary == RUST and source.suffix in (".env", ".dotenv"):
                        self.assertFalse(out.stat().st_mode & 0o077)
                    out.unlink()
                self.assertEqual(*result)
                return result[0]
            for ext in ("env", "dotenv"):
                templates = []
                for binary in (GO, RUST):
                    out = root / f"sample.{ext}"
                    config(binary, "gen", out)
                    templates.append(out.read_bytes())
                    # Viper writes sequences as a string, which cannot reload as plugins.
                    config(binary, "check", "-c", out, ok=False)
                self.assertEqual(*templates)
                sample = root / f"config.{ext}"
                sample.write_text('export LOG.level=info # text\napi.status: false\napi.http="127.0.0.1:0"\n')
                for binary in (GO, RUST):
                    config(binary, "check")
                    config(binary, "check", "-c", sample)
                self.assertEqual(converted(sample, "json"),
                                 {"log": {"level": "info"}, "api": {"status": "false", "http": "127.0.0.1:0"}})
                sample.unlink()
            dotted = root / "sample.env"
            lines = ("MOSDNS_DOT_TEST=lower\nMOSDNS_TEST_MODE=ignored\n"
                     'X=$MOSDNS_DOT_TEST\nY="${MOSDNS_TEST_MODE}\\n# ok" # comment\n'
                     "Z='$MOSDNS_DOT_TEST'\nLITERAL=\\$MOSDNS_DOT_TEST\n"
                     'MULTI="one\ntwo"\nkey.empty=\n')
            for encoding in ("utf-8-sig", "utf-16"):
                dotted.write_bytes(lines.replace("\n", "\r\n").encode(encoding))
                values = converted(dotted, "json")
                self.assertEqual(values["y"], "compare\n# ok")
                self.assertEqual(values["x"], "lower")
                self.assertEqual(values["z"], "$MOSDNS_DOT_TEST")
                self.assertEqual(values["literal"], "$MOSDNS_DOT_TEST")
                self.assertEqual(values["multi"], "one\ntwo")
            structured = root / "source.yml"
            structured.write_text("A: {B: x, C: false}\nother: [null, true, {A: name, b: val}]\nlist: []\nn: null\nnum: 1.25\n")
            converted(structured, "env")
            for data in ("BAD-KEY=value\n", 'log.level="unfinished', "invalid\n"):
                dotted.write_text(data)
                for binary in (GO, RUST):
                    config(binary, "conv", "-i", dotted, "-o", "bad.json", ok=False)
                    self.assertFalse((root / "bad.json").exists())

    def test_dotenv_key_paths(self):
        import tomllib
        for raw, tree, flat in [
            (b"LOG.level=info\nlog.LEVEL=info", {"log": {"level": "info"}}, b"LOG_LEVEL=info\n"),
            (b"A..b=one\na..B=one", {"a": {"": {"b": "one"}}}, b"A__B=one\n"),
            (b"a.=two", {"a": {"": "two"}}, b"A_=two\n"),
            (b".a=three", {"": {"a": "three"}}, b"A=three\n"),
            (b"..a.b=four", {"": {"": {"a": {"b": "four"}}}}, b"A_B=four\n"),
            (b"..=five", {"": {"": {"": "five"}}}, b"=five\n"),
            (b"V=old\nv=new\ncopy=$V\nV=new", {"v": "new", "copy": "old"}, b"COPY=old\nV=new\n"),
        ]:
            with self.subTest(raw=raw), tempfile.TemporaryDirectory() as folder:
                env = ENV.copy()
                env.pop("V", None)
                root = Path(folder)
                src = root / "in.env"
                src.write_bytes(raw)
                for binary in (GO, RUST):
                    for ext in ("json", "toml", "yaml", "env", "dotenv"):
                        out = root / ("out." + ext)
                        proc = subprocess.run([binary, "config", "conv", "-i", src, "-o", out],
                                              env=env, capture_output=True, timeout=5)
                        self.assertEqual(proc.returncode, 0, (binary, ext, proc.stderr))
                        if ext == "json":
                            self.assertEqual(json.loads(out.read_bytes()), tree)
                        elif ext == "toml":
                            self.assertEqual(tomllib.loads(out.read_text()), tree)
                        elif ext == "yaml":
                            # Viper drops an empty root on reread unless every segment is empty.
                            restored = root / "restored.json"
                            subprocess.run([GO, "config", "conv", "-i", out, "-o", restored],
                                           env=env, capture_output=True, timeout=5, check=True)
                            expected = {} if raw.startswith((b".a=", b"..a.")) else tree
                            self.assertEqual(json.loads(restored.read_bytes()), expected)
                            restored.unlink()
                        else:
                            self.assertEqual(out.read_bytes(), flat)
                        out.unlink()
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "in.dotenv"
            for raw in (b"A=\xff\na=\xfe", b"a.b=value\nA=other", b"a..b=one\na.=two"):
                src.write_bytes(raw)
                for ext in ("env", "json", "toml", "yaml"):
                    out = src.with_suffix("." + ext)
                    proc = subprocess.run([RUST, "config", "conv", "-i", src, "-o", out],
                                          env=ENV, capture_output=True, timeout=5)
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertFalse(out.exists())
            src.write_bytes(b"log..level=info")
            for binary in (GO, RUST):
                proc = subprocess.run([binary, "config", "check", "-c", src],
                                      env=ENV, capture_output=True, timeout=5)
                self.assertNotEqual(proc.returncode, 0)

    def test_simple_case_conversion(self):
        groups = [
            {"ss": "one", "ß": "two", "ﬀ": "three", "ff": "four", "ΟΣ": "five"},
            {"ᾀ": 1, "ᾐ": 2, "ᾠ": 3, "ᾳ": 4, "ῃ": 5, "ῳ": 6, "ᾷ": 7},
            {"\ua7dd": 1, "\u0277": 2, "\U0001df40": 3, "\U0001df41": 4},
            {"part": {"İ": "i", "ß": "x"}, "entries": [{"ΟΣ": 1, "İ": 2}]},
        ]
        for data in groups:
            for ext in ("json", "yaml"):
                with self.subTest(group=data, ext=ext), tempfile.TemporaryDirectory() as folder:
                    root = Path(folder)
                    src = root / ("in." + ext)
                    src.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
                    for target in ("json", "env"):
                        results = []
                        for binary in (GO, RUST):
                            out = root / (str(len(results)) + "." + target)
                            proc = subprocess.run([binary, "config", "conv", "-i", src, "-o", out],
                                                  env=ENV, capture_output=True, timeout=5)
                            self.assertEqual(proc.returncode, 0, (binary, target, proc.stderr))
                            results.append(json.loads(out.read_bytes()) if target == "json" else out.read_bytes())
                        self.assertEqual(*results)

    def test_dotenv_output_names(self):
        cases = [
            ("yaml", "i: one\nı: two", b"I=one\nI=two\n"),
            ("json", '{"σ": "a", "ς": "b", "ι": "c", "ͅ": "d"}', "Ι=d\nΙ=c\nΣ=b\nΣ=a\n".encode()),
            ("toml", '["group"]\n"ı"="c"\ni="a"\nj="b"', b"GROUP_I=a\nGROUP_J=b\nGROUP_I=c\n"),
            ("yaml", "a: {b: x}\na_b: x", b"A_B=x\n"),
            ("yaml", 'a: {b: 42}\na_b: "42"', b"A_B=42\n"),
            ("yaml", "a: {b: [x, y]}\na_b: [x, y]", b"A_B=[x y]\n"),
            ("json", '{"a.b": 1000000, "a_b": 1e6}', b"A_B=1e+06\n"),
            ("toml", "a_b = 42\n[a]\nb = 42", b"A_B=42\n"),
            ("env", b"a.b=\xff\na_b=\xff", b"A_B=\xff\n"),
            ("dotenv", ".a=z\na=z", b"A=z\n"),
            ("env", "a..b=x\na__b=x", b"A__B=x\n"),
        ]
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for ext, data, expected in cases:
                src = root / ("in." + ext)
                src.write_bytes(data if isinstance(data, bytes) else data.encode())
                for target in ("env", "dotenv"):
                    for binary in (GO, RUST):
                        with self.subTest(source=ext, data=data, target=target, binary=binary):
                            dest = root / ("out." + target)
                            proc = subprocess.run([binary, "config", "conv", "-i", src, "-o", dest],
                                                  capture_output=True, env=ENV, timeout=5)
                            self.assertEqual(proc.returncode, 0, proc.stderr)
                            actual = dest.read_bytes()
                            dest.unlink()
                            self.assertEqual(actual, expected)
            for data in ("a.b: -0.0\na_b: 0.0", "a.b: [{x: 1}]\na_b: [{x: 2}]"):
                src = root / "conflict.yaml"
                src.write_text(data)
                dest = root / "conflict.env"
                proc = subprocess.run([RUST, "config", "conv", "-i", src, "-o", dest],
                                      capture_output=True, env=ENV, timeout=5)
                self.assertNotEqual(proc.returncode, 0)
                self.assertFalse(dest.exists())

    def test_dotenv_numbers(self):
        with tempfile.TemporaryDirectory() as folder:
            def convert(raw, ext, dest):
                src = Path(folder) / f"input.{ext}"
                src.write_text(raw)
                result = []
                for i, binary in enumerate((GO, RUST)):
                    out = Path(folder) / f"output-{ext}-{i}.{dest}"
                    subprocess.run([binary, "config", "conv", "-i", src, "-o", out],
                                   env=ENV, check=True, timeout=10, capture_output=True)
                    result.append(out.read_bytes())
                return result

            values = ("0.0, -0.0, 0.000001, 0.00001, 0.0000123, 0.0001, 999999.9999999999, "
                      "1000000.0, -1000001.001, 10000000.25, 1000000000000000.5, "
                      "1.0e+16, 1.0e+23, 1.7976931348623157e+308, 5.0e-324, -5.0e-324, "
                      "1000000, 9007199254740993, 9223372036854775807")
            for ext, raw in [
                ("json", '{"numbers":[' + values + ',-0,18446744073709551615,{"ttl":1000000}]}'),
                ("yaml", 'numbers: [' + values + ',-0,18446744073709551615,.inf,-.inf,.nan,{ttl: 1000000}]'),
                ("toml", 'numbers = [' + values + ',inf,-inf,nan,{ttl=1000000}]'),
            ]:
                for dest in ("env", "dotenv"):
                    with self.subTest(ext=ext, dest=dest):
                        expected, actual = convert(raw, ext, dest)
                        self.assertEqual(actual, expected)
                        integer = b"1e+06" if ext == "json" else b"1000000"
                        self.assertIn(b"map[ttl:" + integer + b"]", actual)

    def test_dotenv_escapes_and_limits(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            env = dict(ENV)
            env.pop("MOSDNS_SAMPLE_X", None)
            def compare(raw, ok=True):
                src = root / "in.env"
                src.write_bytes(raw)
                values = []
                for i, binary in enumerate((GO, RUST)):
                    out = root / f"out-{i}.json"
                    ret = subprocess.run([binary, "config", "conv", "-i", src, "-o", out],
                                         env=env, capture_output=True, timeout=5)
                    self.assertEqual(ret.returncode == 0, ok, (binary, len(raw)))
                    self.assertEqual(out.exists(), ok)
                    if ok:
                        values.append(json.loads(out.read_bytes()))
                        out.unlink()
                if ok:
                    self.assertEqual(*values)
                    return values[0]

            rows = ["MOSDNS_SAMPLE_X=world", r"A=pre\$lower\$-2\$\$",
                    r'B="\@{lower}\@{}\$\$MOSDNS_SAMPLE_X $MOSDNS_SAMPLE_X"',
                    r"C='\$lower\@{MOSDNS_SAMPLE_X}'", 'D="one" "two" # end',
                    'E="one"tail', "F='a#b' 'c#d'", 'G="first', '  second"',
                    'H="a\tb"', "I\f=value", r'J=\$😀', r'K=\\$lower', 'L="$MOSDNS_SAMPLE_X"']
            for ending in ("\n", "\r", "\r\n"):
                with self.subTest(ending=ending):
                    data = compare(ending.join(rows).encode())
                    self.assertEqual(data["a"], "pre$lower$-2$$")
                    self.assertEqual(data["b"], "@{lower}@{}$$MOSDNS_SAMPLE_X world")
                    self.assertEqual(data["c"], r"\$lower\@{MOSDNS_SAMPLE_X}")
                    self.assertEqual(data["g"], "first\n  second")
                    self.assertEqual(data["j"], "$😀")
                    self.assertEqual(data["l"], "world")
                    self.assertEqual(data["k"], r"\$lower")
            compare(b'K: "a=a\nb"', ok=False)
            for ending in (b"", b"\n", b"\r", b"\r\n"):
                with self.subTest(ending=ending):
                    compare(b"K=" + b"X" * 65533 + ending)
                    compare(b"K=" + b"X" * 65534 + ending, ok=False)
            compare(b'K="first\n' + b"x" * 65535 + b'\nend"')
            compare(b'K="first\n' + b"x" * 65536 + b'\nend"', ok=False)
            for n in (32766, 32767):
                compare(("K=" + "é"*n).encode("utf-16"), ok=(n == 32766))

    def test_dotenv_bom_decoding(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            def compare(raw, expected):
                src = root / "input.dotenv"
                src.write_bytes(raw)
                for binary in (GO, RUST):
                    out = root / "converted.json"
                    result = subprocess.run([binary, "config", "conv", "-i", src, "-o", out],
                                            capture_output=True, timeout=5, env=ENV)
                    self.assertEqual(result.returncode == 0, expected is not None,
                                     (binary, len(raw), raw[:10]))
                    self.assertEqual(out.exists(), expected is not None)
                    if expected is not None:
                        self.assertEqual(json.loads(out.read_bytes()), {"k": expected})
                        if binary == RUST:
                            self.assertFalse(out.stat().st_mode & 0o077)
                        out.unlink()

            # A BOM selects a Unicode decoder before scanning lines.
            for data, value in [(b"\xff", "�"), (b"\xf0\x90", "�"), (b"\xe1\x80a", "�a"),
                                (b"\xed\xa0\x80", "���"), (b"\xc0\xaf", "��"),
                                (b"\xf0\x9f\x98\x80", "😀"), (b"\xf4\x90\x80\x80", "����")]:
                compare(b"\xef\xbb\xbfK=" + data, value)
            for prefix, order in [(b"\xff\xfe", "little"), (b"\xfe\xff", "big")]:
                def units(*values):
                    return b"".join(n.to_bytes(2, order) for n in values)
                start = prefix + units(75, 61)
                for values, expected in [
                    ([0xd83d, 0xde00], "😀"), ([0xd800], "�"), ([0xdc00], "�"),
                    ([0xdc00, 0xdc00], "�"), ([0xdc00, 0xdc00, 0xdc00], "��"),
                    ([0xd800, 0xd83d, 0xde00], "�😀"), ([0xdc00, 0xd83d, 0xde00], "�😀"),
                    ([0xd800, 65], "�A"), ([65, 0xdd00, 66], "A�B"),
                ]:
                    compare(start + units(*values), expected)
                compare(start + b"x", "�")
                compare(start + units(0xd800) + b"x", "��")
                compare(start + units(0xd800, 13, 10, 35, 0xdc00), "�")
                compare(start + units(65)*65530 + units(0xd800), "A"*65530 + "�")
                compare(start + units(65)*65531 + units(0xd800), "A"*65531 + "�")
                compare(start + units(65)*65532 + units(0xd800), None)
                compare(start + units(65)*65531 + units(0xfffd), None)
                compare(start + units(65)*65531 + units(0xdc00, 0xdc00), None)
                compare(start + units(65)*65531 + b"x", "A"*65531 + "�")
                compare(start + units(65)*65531 + units(0xd800, 10), None)
            compare(b"\xef\xbb\xbfK=" + b"A"*65530 + b"\xe1\x80", "A"*65530 + "�")
            compare(b"\xef\xbb\xbfK=" + b"A"*65531 + b"\xe1\x80", "A"*65531 + "�")
            compare(b"\xef\xbb\xbfK=" + b"A"*65532 + b"\xe1\x80", None)
            compare(b"\xef\xbb\xbfK=" + b"A"*65531 + b"\xff", None)
            compare(b"\xef\xbb\xbfK=" + b"A"*65530 + b"\xe1Z", "A"*65530 + "�Z")
            compare(b"\xef\xbb\xbfK=" + b"A"*65534 + b"\nK=\xe1", None)

    def test_dotenv_raw_bytes(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            env = dict(ENV, MOSDNS_RAW_SAMPLE=os.fsdecode(b"e\xffn"))
            for key in ("MOSDNS_RAW_LOCAL", "X", "Y"):
                env.pop(key, None)
            def convert(binary, src, out, ok=True):
                proc = subprocess.run([binary, "config", "conv", "-i", src, "-o", out],
                                      capture_output=True, timeout=5, env=env)
                self.assertEqual(proc.returncode == 0, ok, (binary, src.suffix, out.suffix))
                self.assertEqual(out.exists(), ok)
                if binary == RUST:
                    self.assertNotIn(b"private-data", proc.stdout + proc.stderr)
                    if ok:
                        self.assertFalse(out.stat().st_mode & 0o077)

            def compare(raw, ext, ok=True):
                src = root / "input.env"
                src.write_bytes(raw)
                results = []
                for binary in (GO, RUST):
                    out = root / ("out." + ext)
                    convert(binary, src, out, ok)
                    if not ok:
                        continue
                    if ext in ("yaml", "yml", "toml"):
                        # Go reads both files back. YAML binary data must
                        # survive byte-for-byte, including in nested maps.
                        check = root / "check.env"
                        convert(GO, out, check)
                        results.append(check.read_bytes())
                        check.unlink()
                    else:
                        results.append(json.loads(out.read_bytes()) if ext == "json" else out.read_bytes())
                    out.unlink()
                if ok:
                    self.assertEqual(*results)
                    return results[0]

            samples = [
                b"K=\xf0\x90", b"K=\xed\xa0\x80", b"K='\xff#\\$raw'", b"K=\"\\\xfe\\n\xff\"",
                b'K=\xc2\xa0\xff\xc2\xa0 # tail', b"#\xff\nK=value#\xfd", b"K=old\xff\nK=ok",
                b"K=$MOSDNS_RAW_SAMPLE", b"MOSDNS_RAW_LOCAL=\xc3\nK=$MOSDNS_RAW_LOCAL\xa9",
                b"K=" + bytes(range(128, 256)), b"K=\"\xff\n\x80\"", b"K=A\xf0\x9f\x98\x80\xfe",
                b"nested.K=\xff\nnested.TEXT=\"line\\nx: !binary FF==\\n\\n\"\nother=ok",
                b"TRUE.null=\xc0\xaf\nN.123=\xff\nK='!binary /w=='",
            ]
            for index, raw in enumerate(samples):
                for ext in ("json", "dotenv", "env", "yaml", "yml", "toml"):
                    with self.subTest(index=index, ext=ext):
                        compare(raw, ext)
            deep = b'B=\xff\nX="\\n"\nY=' + b'$X'*256 + b'\n' + b'a.'*63 + b'm=' + b'$Y'*64
            self.assertIn(b"M=" + b"\n"*16384 + b"\n", compare(deep, "yaml"))
            text = "a\u0085\u2028\u2029\ufeffb".encode()
            result = compare(b'B=\xff\nV="a\\\\\\n\\"x\\r"\nT=' + text, "yaml")
            self.assertIn(b"\nT=" + text + b"\n", result)
            self.assertEqual(compare(b"K=\xf0\x90", "json"), {"k": "��"})
            self.assertEqual(compare(b"K=\xff", "env"), b"K=\xff\n")
            compare(b"K=" + b"\xff"*65533, "json")
            compare(b"K=" + b"\xff"*65534, "json", False)
            compare(b"\xff=private-data", "dotenv", False)
            src = root / "input.env"
            for raw in (b"a.b=\xff\na_b=value", b"a.b=value\nA=\xff", b".a=one\na=private-data"):
                src.write_bytes(raw)
                convert(RUST, src, root / "bad.env", False)
            src.write_bytes(b"log.file=private-data\xff")
            check = subprocess.run([RUST, "config", "check", "-c", src],
                                   env=env, capture_output=True, timeout=5)
            self.assertNotEqual(check.returncode, 0)
            self.assertNotIn(b"private-data", check.stdout + check.stderr)

    def test_dotenv_runtime(self):
        for binary in (GO, RUST):
            result = resolve(binary, [sequence("main", "black_hole 192.0.2.71")],
                             [("local.test", 1)], dotenv=True)
            self.assertEqual(result[0][-1][1], socket.inet_aton("192.0.2.71"))

    def test_background_without_listener(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            path = root / "main.yaml"
            secret = "fixture-include-name"
            (root / "nested.env").write_text("include=$MOSDNS_DOT_INCLUDE\n")
            (root / (secret + ".yaml")).write_text("plugins: [{type: cache, tag: store}]\n")
            for binary in (GO, RUST):
                for extra in ("", "plugins: [{type: cache, tag: store}]", "include: [nested.env]"):
                    with self.subTest(binary=binary, extra=extra), tempfile.TemporaryFile() as output:
                        path.write_text("log: {format: json}\n" + extra)
                        env = dict(ENV, MOSDNS_DOT_INCLUDE=secret + ".yaml")
                        with subprocess.Popen([binary, "start", "-c", path, "--cpu=3"], cwd=root,
                                              env=env, stdout=output, stderr=subprocess.STDOUT) as proc:
                            try:
                                until = time.monotonic() + 5
                                while b"all plugins are loaded" not in os.pread(output.fileno(), 65536, 0):
                                    self.assertIsNone(proc.poll(), os.pread(output.fileno(), 65536, 0))
                                    self.assertLess(time.monotonic(), until)
                                    time.sleep(.01)
                                # No management port is available in this scenario.
                                with self.assertRaises(subprocess.TimeoutExpired):
                                    proc.wait(timeout=.15)
                                proc.terminate()
                                self.assertEqual(proc.wait(timeout=5), 0)
                            finally:
                                if proc.poll() is None:
                                    proc.kill()
                        log = os.pread(output.fileno(), 65536, 0)
                        self.assertIn(b"all plugins were closed", log)
                        self.assertNotIn(b"server started", log)
                        self.assertNotIn(b"starting api", log)
                        if binary == RUST:
                            self.assertIn(b"native background, 1 workers", log)
                            if extra.startswith("include"):
                                self.assertNotIn(secret.encode(), log)
                                self.assertNotIn(b"store", log)

    def test_dotenv_startup_logs(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            secret = "fixture-sensitive-" + root.name
            env = dict(ENV, MOSDNS_DOT_SECRET=secret, MOSDNS_DOT_LISTEN="LOCALHOST:0")
            (root / "rules.yaml").write_text(json.dumps(dict(plugins=[sequence("main", "reject 3")])))
            addresses = ["127.0.0.1:0"]
            if sys.platform == "linux":
                addresses.append("@$MOSDNS_DOT_SECRET")
            for listen in addresses:
                with self.subTest(listen=listen):
                    (root / "server.env").write_text(
                        "include=rules.yaml\napi.http=$MOSDNS_DOT_LISTEN\n"
                        "plugins.type=tcp_server\nplugins.tag=$MOSDNS_DOT_SECRET\n"
                        f"plugins.args.entry=main\nplugins.args.listen={listen}\nlog.format=json\n")
                    with subprocess.Popen([RUST, "start", "-c", "server.env"], cwd=root, env=env,
                                          bufsize=0, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
                        try:
                            self.assertTrue(select.select([proc.stdout], [], [], 5)[0])
                            ready = proc.stdout.readline()
                            self.assertIn(b"native TCP", ready)
                            proc.terminate()
                            output, _ = proc.communicate(timeout=5)
                            self.assertEqual(proc.returncode, 0, output)
                        finally:
                            if proc.poll() is None:
                                proc.kill()
                    output = ready + output
                    self.assertNotIn(secret.encode(), output)
                    self.assertNotIn(b"LOCALHOST", output)
                    self.assertIn(b"starting api http server", output)
                    self.assertIn(b"tcp server started", output)
                    self.assertIn(b"all plugins were closed", output)

    def test_dotenv_sensitive_errors(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for source in ("A: x\na: y", "a: {b: x}\na_b: y"):
                (root / "keys.yaml").write_text(source, encoding="utf-8")
                proc = subprocess.run([RUST, "config", "conv", "-i", "keys.yaml", "-o", "keys.env"],
                                      env=ENV, cwd=root, capture_output=True, timeout=5)
                self.assertNotEqual(proc.returncode, 0)
                self.assertFalse((root / "keys.env").exists())
            sentinel = "test-only-secret-63571"
            env = dict(ENV, MOSDNS_DOT_SECRET=sentinel)
            path = root / "test.env"
            (root / "config.yaml").write_text("include: [child.yaml]\n")
            (root / "child.yaml").write_text("include: [test.env]\n")
            for name in ("test.env", "config.yaml"):
                for key in ("plugins", "include", "api.status"):
                    path.write_text(key + "=$MOSDNS_DOT_SECRET\n")
                    proc = subprocess.run([RUST, "config", "check", "-c", name],
                                          env=env, cwd=root, capture_output=True, timeout=5)
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertIn(b"dotenv", proc.stderr)
                    self.assertNotIn(sentinel.encode(), proc.stdout + proc.stderr)

    def test_empty_dotted_components(self):
        import tomllib
        cases = [
            ("a..b: 1", {"a": {"": {"b": 1}}}, b"A__B=1\n"),
            (".a: b", {"": {"a": "b"}}, b"A=b\n"),
            ("a.: b", {"a": {"": "b"}}, b"A_=b\n"),
            (".: value", {"": {"": "value"}}, b"=value\n"),
            ("..: value", {"": {"": {"": "value"}}}, b"=value\n"),
            ("log..level: warn", {"log": {"": {"level": "warn"}}}, b"LOG__LEVEL=warn\n"),
            ("a: {'.b': 2}", {"a": {"": {"b": 2}}}, b"A__B=2\n"),
            ("a: {'': 2}", {"a": {"": 2}}, b"A_=2\n"),
            ("'': {x: y}", {}, b""),
            ("'': {'': {x: y}}", {}, b""),
            ("'': {'': 'v'}", {"": {"": "v"}}, b"=v\n"),
            ("'': x", {"": "x"}, b"=x\n"),
            ("'.inf': 3", {"": {"inf": 3}}, b"INF=3\n"),
            (".inf: 1", {"": {"inf": 1}}, b"INF=1\n"),
            ("!!float '.inf': x", {"": {"inf": "x"}}, b"INF=x\n"),
            ("-.Inf: x", {"-": {"inf": "x"}}, b"-_INF=x\n"),
            ("+.INF: x", {"+": {"inf": "x"}}, b"+_INF=x\n"),
            (".NaN: x", {"": {"nan": "x"}}, b"NAN=x\n"),
            ("a: {<<: {.inf: a}}", {"a": {"": {"inf": "a"}}}, b"A__INF=a\n"),
        ]
        for raw, expected, env in cases:
            for binary in (GO, RUST):
                with self.subTest(binary=binary, raw=raw), tempfile.TemporaryDirectory() as folder:
                    src = Path(folder) / "source.yaml"
                    src.write_text(raw + "\n")
                    for suffix in ("json", "toml", "env", "yaml"):
                        dest = Path(folder) / ("out." + suffix)
                        p = subprocess.run([binary, "config", "conv", "-i", src, "-o", dest],
                                           capture_output=True, env=ENV, timeout=4)
                        self.assertEqual(p.returncode, 0, (suffix, p.stderr))
                        if suffix == "env":
                            self.assertEqual(dest.read_bytes(), env)
                        elif suffix == "toml":
                            self.assertEqual(tomllib.loads(dest.read_text()), expected)
                        elif suffix == "json":
                            self.assertEqual(json.loads(dest.read_bytes()), expected)
                        else:
                            # A second Viper read drops an empty root prefix
                            # unless an all-empty path reaches a leaf.
                            reread = Path(folder) / "reparsed.json"
                            p = subprocess.run([GO, "config", "conv", "-i", dest, "-o", reread],
                                               capture_output=True, env=ENV, timeout=4)
                            self.assertEqual(p.returncode, 0, p.stderr)
                            value = {} if raw in (".a: b", "'.inf': 3", ".inf: 1", "!!float '.inf': x", ".NaN: x") else expected
                            self.assertEqual(json.loads(reread.read_bytes()), value)
        for raw, ok in [("log..level: warn", False), (".a: b", False), ("a.: b", False),
                        ("'': {'x.y': null, x: {y: 1}, '.x.y': 2}", False),
                        ("'': {x: [1], '.x.-0': 2}", False),
                        ("'': {plugins: [{type: bogus}]}", True), ("'': x", False)]:
            for binary in (GO, RUST):
                with self.subTest(binary=binary, raw=raw), tempfile.TemporaryDirectory() as folder:
                    src = Path(folder) / "source.yaml"
                    src.write_text(raw + "\n")
                    p = subprocess.run([binary, "config", "check", "-c", src],
                                       capture_output=True, env=ENV, timeout=4)
                    self.assertEqual(p.returncode == 0, ok, p.stderr)

    def test_empty_root_selection(self):
        cases = [
            ("'': {'x.y': null, x: {y: 1}, '.x.y': 2}", {"": {"x": {"y": 1}}}),
            ("'': {'x.y': null, x: {y: false}, '.x.y': 2}", {"": {"x": {"y": False}}}),
            ("'': {x: [1], '.x.-0': 2}", {"": {"x": {"-0": 1}}}),
            ("'': {x: [1], '.x.-00': 2, '.x.+0': 3}", {"": {"x": {"-00": 1, "+0": 1}}}),
            ("'': {x: [1, 2], '.x.0': 5, '.x.00': 7}", {"": {"x": {"0": 1, "00": 1}}}),
            ("'': {x: 1, '.x': 2}\n.x: null", {"": {"x": 1}}),
            ("'': {x: {y: 1}, '.x.y': 2}\n.x: {y: 3}", {"": {"x": {"y": 3}}}),
            ("'': {x: 1, '.x': 2}", {"": {"x": 1}}),
            ("'': {x: 1, '.x': 2, y: 3}", {"": {"x": 1}}),
            ("'': {x: 1, '.x': 2}\n.x: 4", {"": {"x": 4}}),
            ("'': {'x.y': 1, '.x.y': 2}", {"": {"x": {"y": 1}}}),
            ("'': {x: {y: 1}, '.x.y': 2}", {"": {"x": {"y": 1}}}),
            ("'': {x: {y: 1}, '.x': 2}", {"": {"x": {"y": 1}}}),
            ("'': {'': {x: 1}, '..x': 2}", {"": {"": {"x": 1}}}),
            ("'': {x: [1, 2], '.x.1': 5}", {"": {"x": {"1": 2}}}),
            ("'': {'.x': 1, x: 2, '': v}", {"": {".x": 1, "x": 2, "": "v"}}),
            ("'': {null: a, x: 1}", {"": {"": "a", "x": 1}}),
            ("'': {'': {~: x}}", {"": {"": {"": "x"}}}),
            ("'': {a: .inf}\nx: 1", {"x": 1}),
            ("'': {a: .nan}", {}),
            ("'': {a: .nan}\ny: .inf", None),
            ("'': {'': 1, a: .inf}", None),
        ]
        for raw, expected in cases:
            for binary in (GO, RUST):
                with self.subTest(binary=binary, raw=raw), tempfile.TemporaryDirectory() as folder:
                    src, dest = Path(folder) / "in.yaml", Path(folder) / "out.json"
                    src.write_text(raw + "\n")
                    p = subprocess.run([binary, "config", "conv", "-i", src, "-o", dest],
                                       capture_output=True, env=ENV, timeout=4)
                    if expected is None:
                        self.assertNotEqual(p.returncode, 0)
                        self.assertEqual(dest.read_bytes(), b"")
                    else:
                        self.assertEqual(p.returncode, 0, p.stderr)
                        self.assertEqual(json.loads(dest.read_bytes()), expected)

    def test_equivalent_configuration_keys(self):
        for ext, raw in [
            ("json", '{"log":{"level":"info","Level":"info","LEVEL":"info"}}'),
            ("dotenv", "LOG.Level=info\nlog.level=info"),
            ("toml", '[log]\nLeVeL="info"\nLEVEL="info"'),
            ("yaml", "LOG: {Level: info, production: true}\nlog: {PRODUCTION: true, level: info}"),
            ("yaml", "LOG: {file: test.log, buffer.enabled: true}\n"
                     "log: {file: test.log, buffer: {enabled: true}}"),
            ("yaml", "log: {level: info}\nLOG.Level: info"),
            ("yaml", "LOG.Level: info\nlog: {level: info}"),
            ("yaml", "plugins: [{type: sleep, TYPE: sleep, args: {duration: 1, Duration: 1}}]"),
            ("yaml", "Plugins: [{type: sleep, args: {duration: 1}}]\n"
                     "plugins: [{TYPE: sleep, args: {Duration: 1}}]"),
        ]:
            with self.subTest(ext=ext, raw=raw), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                source = root / ("example." + ext)
                source.write_text(raw + "\n")
                launcher = root / "include.yaml"
                launcher.write_text("include: [" + source.name + "]\n")
                results = []
                for binary in (GO, RUST):
                    for path in (source, launcher):
                        proc = subprocess.run([binary, "config", "check", "-c", path],
                                              env=ENV, capture_output=True, cwd=root, timeout=4)
                        self.assertEqual(proc.returncode, 0, (binary, path, proc.stderr))
                    dest = root / (str(len(results)) + ".json")
                    subprocess.run([binary, "config", "conv", "-i", source, "-o", dest],
                                   env=ENV, capture_output=True, check=True, timeout=4)
                    results.append(json.loads(dest.read_bytes()))
                self.assertEqual(*results)
        main = sequence("main", "black_hole 192.0.2.16")
        main.update(TYPE="sequence", Args=[{"Exec": "black_hole 192.0.2.16"}])
        self.assertEqual(self.compare([main])[0][-1][1], socket.inet_aton("192.0.2.16"))

    def test_json_equivalent_numbers(self):
        for a, b in [("1", "1.0"), ("1e0", "1"), ("0", "0.0"), ("-0", "-0.0"),
                     ("-2.0", "-2"), ("9007199254740992", "9007199254740993.0")]:
            with self.subTest(a=a, b=b), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                src = root / "numbers.json"
                src.write_text('{"plugins":[{"type":"hosts","tag":' + a + ',"TAG":' + b + '}]}')
                include = root / "include.yaml"
                include.write_text("include: [numbers.json]\n")
                for binary in (GO, RUST):
                    for path in (src, include):
                        subprocess.run([binary, "config", "check", "-c", path], cwd=root,
                                       capture_output=True, env=ENV, timeout=5, check=True)
                src.write_text('{"a.b":[' + a + '],"A":{"B":[' + b + ']}}')
                for target in ("json", "toml", "env"):
                    outputs = []
                    for i, binary in enumerate((GO, RUST)):
                        dest = root / f"out{i}.{target}"
                        subprocess.run([binary, "config", "conv", "-i", src, "-o", dest],
                                       capture_output=True, env=ENV, timeout=5, check=True)
                        outputs.append(dest.read_bytes())
                    self.assertEqual(*outputs)
        for ext, data in [("json", '{"n":0,"N":-0.0}'), ("json", '{"n":1,"N":1.0000000000000002}'),
                          ("yaml", "n: 1\nN: 1.0"), ("toml", "n=1\nN=1.0")]:
            with self.subTest(ext=ext, data=data), tempfile.TemporaryDirectory() as folder:
                src = Path(folder) / ("input." + ext)
                src.write_text(data + "\n")
                p = subprocess.run([RUST, "config", "conv", "-i", src, "-o", src.with_name("out.json")],
                                   capture_output=True, env=ENV, timeout=5)
                self.assertNotEqual(p.returncode, 0)

    def test_float_plugin_tags(self):
        for ext, template in [
            ("yaml", 'plugins: [{type: hosts, tag: NUMBER}, {type: sequence, args: [{exec: "$TAG"}]}]'),
            ("json", '{"plugins":[{"type":"hosts","tag":NUMBER},{"type":"sequence","args":[{"exec":"$TAG"}]}]}'),
            ("toml", 'plugins=[{type="hosts",tag=NUMBER},{type="sequence",args=[{exec="$TAG"}]}]'),
        ]:
            numbers = [("1000000000000000.25", "1000000000000000.2"),
                       ("-1000000000000000.25", "-1000000000000000.2"),
                       ("1e-7", "0.0000001"), ("1e21", "1000000000000000000000"), ("-0.0", "-0")]
            if ext != "json":
                dot = "." if ext == "yaml" else ""
                numbers += [(dot + "inf", "+Inf"), ("-" + dot + "inf", "-Inf"), (dot + "nan", "NaN")]
            for raw, tag in numbers:
                with self.subTest(ext=ext, raw=raw), tempfile.TemporaryDirectory() as folder:
                    src = Path(folder) / ("tags." + ext)
                    src.write_text(template.replace("NUMBER", raw).replace("TAG", tag) + "\n")
                    for binary in (GO, RUST):
                        subprocess.run([binary, "config", "check", "-c", src],
                                       env=ENV, capture_output=True, check=True, timeout=5)

    def test_dotted_configuration(self):
        for enabled in (True, False):
            def check(port):
                status, _, body = self.status_request(port, "/graph")
                self.assertEqual(b'"plugins"' in body, enabled)
                self.assertEqual(status, 200)
                if not enabled:
                    self.assertTrue(body.startswith(b"Invalid request GET /status/graph\n"))
            for binary in (GO, RUST):
                with self.subTest(binary=binary, status=enabled):
                    settings = {"API.Status": enabled, "Log.level": "info", "LOG.format": "json"}
                    result = resolve(binary, [sequence("main", "black_hole 192.0.2.94")],
                                     [("dotted.test", 1)], after=check, api_options={}, settings=settings)
                    self.assertEqual(result[0][-1][1], socket.inet_aton("192.0.2.94"))

    def test_dotted_leaf_precedence(self):
        cases = [
            ({"a": {"b": "one"}, "a.b": "two"}, {"a": {"b": "two"}}),
            ({"a": {"b.c": "one"}, "A.B": {"c": False}}, {"a": {"b": {"c": False}}}),
            ({"a.b": {"c": ["one"]}, "A.B.C": []}, {"a": {"b": {"c": []}}}),
            ({"a": {"b": True}, "A.B": [{"Key.X": 1}]}, {"a": {"b": [{"key.x": 1}]}}),
            ({"a.b": {"c": 1}, "a": {"b.c": 2}, "A.B.C": 3}, {"a": {"b": {"c": 3}}}),
            ({"a.b": None, "a": {"b": 0}}, {"a": {"b": 0}}),
            ({"a": {"b": 0.0}, "A.B": -0.0}, {"a": {"b": -0.0}}),
        ]
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for source in (root / "in.json", root / "in.yaml"):
                for doc, expected in cases:
                    for data in (doc, dict(reversed(doc.items()))):
                        source.write_text(json.dumps(data))
                        for suffix in ("json", "yaml", "toml", "env"):
                            with self.subTest(source=source, data=data, suffix=suffix):
                                outputs = []
                                for binary in (GO, RUST):
                                    dest = root / ("out." + suffix)
                                    subprocess.run([binary, "config", "conv", "-i", source, "-o", dest],
                                                   check=True, capture_output=True, env=ENV, timeout=5)
                                    outputs.append(dest.read_bytes())
                                    dest.unlink()
                                self.assertEqual(*outputs)
                                if suffix == "json":
                                    self.assertEqual(json.loads(outputs[0]), expected)

    def test_dotted_leaf_nonfinite(self):
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "in.yaml"
            for bad in (".inf", "-.inf", ".nan", "[.inf]", "[{x: .nan}]"):
                for nested, direct, ok in ((bad, "ok", True), ("ok", bad, False), (bad, "null", False)):
                    src.write_text(f"a: {{b: {nested}}}\na.b: {direct}\n")
                    for binary in (GO, RUST):
                        with self.subTest(binary=binary, nested=nested, direct=direct):
                            dest = src.with_suffix(".json")
                            result = subprocess.run([binary, "config", "conv", "-i", src, "-o", dest],
                                                    capture_output=True, env=ENV, timeout=5)
                            self.assertEqual(result.returncode == 0, ok, result.stderr)
                            if ok:
                                self.assertEqual(json.loads(dest.read_bytes()), {"a": {"b": "ok"}})
                            else:
                                self.assertEqual(dest.read_bytes(), b"")
                            dest.unlink()

    def test_dotted_leaf_load(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "entry.json"
            inc = root / "include.yaml"
            inc.write_text("include: [entry.json]\n")
            # Includes decode typed fields, but only the main configuration
            # initializes the logger and validates its level name.
            for doc, ok, include_ok in (
                ({"LOG": {"level": "invalid"}, "Log.Level": "info"}, True, True),
                ({"LOG": {"level": "info"}, "Log.Level": "invalid"}, False, True),
                ({"LOG": {"level": "warn"}, "Log.Level": "debug"}, True, True),
                ({"LOG": {"level": "invalid"}, "Log.Level": None}, False, True),
                ({"log": {"sampling": {"enabled": "bad"}}, "Log.Sampling.Enabled": False}, True, True),
                ({"log": {"sampling": {"enabled": False}}, "Log.Sampling.Enabled": "bad"}, False, False),
                ({"log": {"sampling": {"enabled": "bad"}}, "Log.Sampling.Enabled": None}, False, False),
            ):
                for data in (doc, dict(reversed(doc.items()))):
                    source.write_text(json.dumps(data))
                    for binary in (GO, RUST):
                        for path, expected in ((source, ok), (inc, include_ok)):
                            with self.subTest(binary=binary, data=data, path=path):
                                res = subprocess.run([binary, "config", "check", "-c", path],
                                                     cwd=root, capture_output=True, env=ENV, timeout=5)
                                self.assertEqual(res.returncode == 0, expected, res.stderr)
            for binary in (GO, RUST):
                answer = resolve(binary, [sequence("main", "black_hole 192.0.2.42")],
                                 [("dotted.test", 1)], log=root / f"startup-{binary == RUST}.log",
                                 log_options={"level": "invalid"}, settings={"LOG.Level": "info"})
                self.assertEqual(answer[0][-1][1], socket.inet_aton("192.0.2.42"))

    def test_conversion_selected_maps(self):
        cases = []
        for mapping in ({}, {"enabled": None}, {"metadata": {}}, {"value": 1, "extra": None},
                        {"nested.prop": None, "key": 1},
                        {"x": {"y": None}}, {"list": [{"Name": None, "Key.X": True}]}):
            for flat, nested in ((mapping, None), (None, mapping)):
                cases.append({"Log.Sampling": flat, "log": {"SAMPLING": nested}})
        cases += [{"a": {"b.c": {"x": None}}, "a.b": {"c": None}, "a.b.c": {"y": None}},
                  {"A": {"x": None, "k": 1}, "a": {"k": 1}}, {"A": {"x": {}}, "a": {}},
                  {"": {"x": None}, "x": {"y": None}}, {"": {".x": None}, ".x": {"y": None}},
                  {"a.b": {}, "a": {"b": 1}}, {"a.b": {"x": 1}, "a": {"b": "v"}},
                  {"a": 1, "a.b": None}, {"a": 2, "a.b": {}}, {"a": None, "a.b": {}},
                  {"a": {"b": None}, "a.b": False}, {"a": {"b": {}}, "a.b": 1},
                  {"": {"x": {}, ".x": 1}}, {"": {"": 1, "child": None, "empty": {}}}]
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for i, config in enumerate(cases):
                for ext, data in (("yaml", config), ("json", dict(reversed(config.items())))):
                    source = root / ("input." + ext)
                    source.write_text(json.dumps(data))
                    for target in ("json", "yaml", "toml", "env"):
                        with self.subTest(config=config, ext=ext, target=target):
                            outputs = []
                            for binary in (GO, RUST):
                                dest = root / f"{i}-{ext}-{len(outputs)}.{target}"
                                subprocess.run([binary, "config", "conv", "-i", source, "-o", dest],
                                               check=True, capture_output=True, env=ENV, timeout=5)
                                outputs.append(dest.read_bytes())
                            self.assertEqual(*outputs)

    def test_conversion_nested_selection(self):
        # Main can also merge a.b.x into the selected a.b. Rust keeps
        # the complete map in both orders. Compare with that Go result.
        config = {"a": {"b": None}, "a.b": {"x": None}, "a.b.x": {"y": None}}
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for ext in ("json", "yaml", "toml", "env"):
                outputs = []
                for binary, data in ((GO, {"a": {"b": None}, "a.b": {"x": None}}),
                                     (RUST, config), (RUST, dict(reversed(config.items())))):
                    src = root / "input.json"
                    src.write_text(json.dumps(data))
                    dest = root / f"{len(outputs)}.{ext}"
                    subprocess.run([binary, "config", "conv", "-i", src, "-o", dest],
                                   check=True, capture_output=True, env=ENV, timeout=5)
                    outputs.append(dest.read_bytes())
                self.assertEqual(outputs, [outputs[0]] * 3)

    def test_settings_conversion(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            def convert(binary, source, suffix):
                out = root / f"converted.{suffix}"
                subprocess.run([binary, "config", "conv", "-i", source, "-o", out],
                               capture_output=True, check=True, env=ENV, timeout=5)
                data = out.read_bytes()
                out.unlink()
                return data

            for ext, raw in [
                ("json", '{"Log.Level":"info","Log":{"Buffer.Enabled":false},'
                         '"Data":[{"Tag":"Name","A.B":123,"nil":null,"nested":{}}],'
                         '"ignore":null,"Map":{"empty":{}},"Empty":[],"Zero":-0.0,"Text":"-0.0"}'),
                ("yaml", 'Log.Level: info\nLog: {Buffer.Enabled: false}\n'
                         'Data: [{Tag: Name, A.B: 123, nil: null, nested: {}}]\n'
                         'ignore: null\nMap: {empty: {}}\nEmpty: []\nZero: -0.0\nText: "-0.0"\n'),
                ("toml", '"Log.Level"="info"\nLog."Buffer.Enabled"=false\n'
                         'Data=[{Tag="Name","A.B"=123,nested={}}]\n'
                         'Empty=[]\nZero=-0.0\nText="-0.0"\n'),
            ]:
                source = root / f"src.{ext}"
                source.write_text(raw)
                for target in ("json", "yaml", "yml", "toml", "env", "dotenv"):
                    with self.subTest(src=ext, dest=target):
                        results = []
                        for writer in (GO, RUST):
                            data = convert(writer, source, target)
                            if target in ("env", "dotenv"):
                                results.append(data)
                                continue
                            intermediate = root / f"result.{target}"
                            intermediate.write_bytes(data)
                            for reader in (GO, RUST):
                                obj = json.loads(convert(reader, intermediate, "json"), parse_int=float)
                                self.assertEqual(obj["log"], {"level":"info", "buffer":{"enabled":False}})
                                self.assertEqual(obj["data"][0]["a.b"], 123)
                                self.assertEqual(obj["text"], "-0.0")
                                self.assertEqual(obj["empty"], [])
                                self.assertNotIn("ignore", obj)
                                self.assertNotIn("map", obj)
                                if target in ("yaml", "yml"):
                                    self.assertEqual(obj["zero"].hex(), "0x0.0p+0")
                                results.append(obj)
                        for result in results[1:]:
                            self.assertEqual(results[0], result)
            for raw in ("", "null", "{}", "log: null", "log: {rotation: {}}", "include: null"):
                source = root / "empty.yaml"
                source.write_text(raw)
                for binary in (GO, RUST):
                    self.assertEqual(json.loads(convert(binary, source, "json")), {})
                    subprocess.run([binary, "config", "check", "-c", source], env=ENV,
                                   capture_output=True, check=True, timeout=5)
            source = root / "numbers.json"
            source.write_text('{"Numbers":[9007199254740993,18446744073709551615,"9007199254740993"]}')
            for writer in (GO, RUST):
                converted = root / "numbers.toml"
                converted.write_bytes(convert(writer, source, "toml"))
                for reader in (GO, RUST):
                    values = json.loads(convert(reader, converted, "json"), parse_int=float)
                    self.assertEqual(values["numbers"], [float(2**53),float(2**64),"9007199254740993"])

    def test_toml_datetime_conversion(self):
        import tomllib
        raw = """Date = 2026-01-01
Clock = 12:34
Local = 2026-01-01 01:02:03.123000
When = 2024-02-29T01:02:03.0400+05:30
Quoted = "2026-01-01"
List = [01:02:03.700, 2026-01-01T03:04, 2026-02-01, "01:02:03.700"]
[Mixed]
"$__toml_private_datetime" = "not a date"
item = {time = 12:34:56.000, flag = true}
[[Rows]]
Time = 2026-01-01t01:02:03.003000z
[[Rows]]
Time = 2026-01-01T01:02:03-00:00
"""
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "in.toml"
            src.write_text(raw)
            def convert(program, source, name):
                out = src.with_name(name)
                p = subprocess.run([program, "config", "conv", "-i", source, "-o", out],
                                   capture_output=True, env=dict(ENV, TZ="UTC"), timeout=4)
                self.assertEqual(p.returncode, 0, p.stderr)
                return out
            for ext in ("json", "toml", "yaml", "env"):
                with self.subTest(ext=ext):
                    def result(program, name):
                        out = convert(program, src, f"{name}.{ext}")
                        if ext == "env":
                            return sorted(out.read_text().splitlines())
                        if ext == "toml":
                            return tomllib.loads(out.read_text()), json.loads(convert(
                                GO, out, f"roundtrip-{name}.json").read_bytes())
                        if ext == "yaml":
                            out = convert(GO, out, f"read-{name}.env")
                            return sorted(out.read_text().splitlines())
                        return json.loads(out.read_bytes())
                    reference = result(GO, "go")
                    self.assertEqual(result(RUST, "rs"), reference)
                    if ext == "json":
                        self.assertEqual(reference["local"], "2026-01-01T01:02:03.123000")
                        self.assertEqual(reference["when"], "2024-02-29T01:02:03.04+05:30")
                        self.assertEqual(reference["mixed"]["$__toml_private_datetime"], "not a date")

    def test_yaml_key_order(self):
        # Compare pairs separately. With wrapping arithmetic there need
        # not be a unique order for a group of three or more keys.
        from itertools import combinations
        endings = ["", "0", "00", "1", "02", "0001", "10", "100", "a", "_", "_b", "9", "99",
                   "9223372036854775807", "9223372036854775808", "18446744073709551616",
                   "010000000000000000000", "0" * 32 + "1", "9" * 40, "1" * 35,
                   "٠", "２", "३", "5٢", "010", "0b", "ñ", "\u088f", "\U00011de0",
                   "\U00010940", "\U00011de9", "\U00016ebb"]
        pairs = [{prefix + a: "left", prefix + b: "right"}
                 for prefix in ("x", "x0", "x00", "x1", "x10", "x8", "x٠", "x٣٣", "x01",
                                "x111111111111111111", "x1844674407370955161", "x\U00011de0")
                 for a, b in combinations(endings, 2)]
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "input.json"
            src.write_text(json.dumps({"pairs": pairs}, ensure_ascii=False))
            outputs = []
            for idx, binary in enumerate((GO, RUST)):
                dest = Path(folder) / f"out{idx}.yaml"
                subprocess.run([binary, "config", "conv", "-i", src, "-o", dest],
                               check=True, env=ENV, timeout=15, capture_output=True)
                rows = dest.read_bytes().split(b"\n    - ")[1:]
                self.assertEqual(len(rows), len(pairs))
                outputs.append(rows)
            for pair, left, right in zip(pairs, *outputs):
                self.assertEqual(left, right, pair)

    def test_yaml_output_bytes(self):
        samples = [
            ("json", json.dumps({"z": 0, "X2": "yes", "x10": "Yes", "x01": "NO", "X1": "off",
                                 "x1a": "on", "x1_": "key", "x_a": "quoted: text", "x": "é"})),
            ("json", json.dumps({"x٣": 1, "x11": 2, "x9223372036854775808": 3,
                                 "x2": 4, "x０": 1, "x10": 2, "x8m": 5})),
            ("json", json.dumps({"text": ["", "True", "null", "~", "<<", "01", "09", "0o12",
                                          "1_0", "1:32:19", "12:70", "1e4", "2026-1-1", "!ref",
                                          "- arg", "---x", "a: b", "a #b", "'hi'", "a:b", "a#b"]})),
            ("json", json.dumps({"items": ["\0\a\b\t\n\v\f\r\x1b\x1f\x7f\u0085\u00a0\u2028\u2029",
                                           "quote\"\\\t", "你好😀", "\ufeffx", "\ufeffé中", "\ufeff\u00a0#é", "\n", "\n\n", "a\nb", "a\nb\n", "a\nb\n\n"]})),
            ("json", '{"x":[null, 1, -0.0, 1e-6, 1e-5, 1e-4, 999999.5, 1000000, 1e20, 5e-324]}'),
            ("json", json.dumps({"x": [[1, 2], [{"a": [1, {"b": True, "a": None}], "b": "ok"}],
                                       {"nested": {"a": []}, "b": [[], {}, None]}, [[[1], 2], 3]]})),
            ("json", json.dumps({"k" * 128: "short", "长" * 43: "long", "a\nb": "key", "": "empty"})),
            ("yaml", "plugins:\n  - type: sequence\n    tag: main\n    args:\n"
                     "      - matches: [qtype 1, '!has_resp']\n        exec: black_hole 192.0.2.17\n"),
            ("yaml", "a: &v !!binary /w==\nb: [*v, !!binary QQ==]\ntext: !!str 08\n"
                     "when: 2026-12-29\nmore: [.nan, .inf, -.inf, 18446744073709551615]\n"),
            ("yaml", "long: !!binary " + base64.b64encode(b'\xff' * 125).decode()),
            ("toml", "t=2026-12-29T12:34:56.550Z\na=2026-12-29\nb=12:34:56\n"
                     "c=2026-12-29T12:34:56.550\n[[child]]\nx=[1.25, 1e9]"),
            ("env", b"B=hi\nA.key=off\nA.val=007\nC=\xff\n"),
            ("dotenv", 'P.list="one\\ntwo"\nP.name="a: b"\nother=foo\n'),
            ("yaml", "{}"),
        ]
        for i, (source, value) in enumerate(samples):
            with tempfile.TemporaryDirectory() as folder:
                src = Path(folder) / ("in." + source)
                src.write_bytes(value if isinstance(value, bytes) else value.encode())
                for target in ("yaml", "yml"):
                    with self.subTest(i=i, source=source, target=target):
                        outputs = []
                        for j, binary in enumerate((GO, RUST)):
                            dest = src.with_name(f"out{j}.{target}")
                            subprocess.run([binary, "config", "conv", "-i", src, "-o", dest],
                                           env=ENV, capture_output=True, timeout=5, check=True)
                            outputs.append(dest.read_bytes())
                        self.assertEqual(*outputs)

    def test_yaml_unicode_layout(self):
        lines = [
            "a: hi\nb: 2\n", "a:\n  b: hi\n", "a: one # note\nb: two\n",
            "a: [one,\n  two]\n", "a: 'abc\n  foo'\nb: two\n",
            "a: 2026-01-02\n  03:04:05\n", "a: &t 2026-01-02\n  03:04:05\nb: *t\n",
            "a: hello\r\n  world\nb: |-\n  hello\r\n  world\n",
            "a: plain\n  more\n", "name: &k hello\n*k: world\nv: one\n  two\n",
            "a: |\n  hello\n  world\n", "a: >-\n  hello\n  world\n",
            "a: >+ # text\n  hello\n\n  world\n\nb: two\n",
            "'a| # key': |- # |\n  abc\nb: ok\n", "'a> # key': >\n  abc\nb: ok\n",
            "a: |+\n\nb: ok\n", "a: |\n  x\n  y",
            "a: |2-\n   indented\n  world\nb: two\n",
            "a: |+\n\n  hello\n   extra\n  text\n\n",
            "a: &x >-\n  中文\n  text\nb: *x\n",
            "a: |\n  a # text\n  b\n---\nb: next\n",
            "rows:\n  - tag: x\n    value: >\n      hello\n      world\n    other: ok\n",
        ]
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "in.yaml"
            for sep in ("\x85", "\u2028", "\u2029"):
                for i, text in enumerate(lines):
                    with self.subTest(sep=ord(sep), case=i):
                        src.write_text(text.replace("\n", sep))
                        outputs = []
                        for j, exe in enumerate((GO, RUST)):
                            out = src.with_name(f"out{j}-{i}-{ord(sep)}.json")
                            subprocess.run([exe, "config", "conv", "-i", src, "-o", out],
                                           env=ENV, capture_output=True, timeout=5, check=True)
                            outputs.append(out.read_bytes())
                        self.assertEqual(*outputs)

    def test_yaml_unicode_layout_runtime(self):
        source = ("# local rule\nplugins:\n  - tag: main\n    type: sequence\n"
                  "    args:\n      - exec: |-\n          black_hole 192.0.2.12\n")
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "include.yml"
            for sep in ("\x85", "\u2028", "\u2029"):
                src.write_text(source.replace("\n", sep))
                for exe in (GO, RUST):
                    with self.subTest(sep=ord(sep), exe=exe):
                        subprocess.run([exe, "config", "check", "-c", src], env=ENV,
                                       capture_output=True, timeout=5, check=True)
                        result = resolve(exe, [], [("a.test", 1)], settings=dict(include=[str(src)]))
                        self.assertEqual(result[0][-1][-1], socket.inet_aton("192.0.2.12"))

    def test_yaml_quoted_line_breaks(self):
        # Raw NEL folds like LF. LS and PS survive, but the indentation
        # added by the Go emitter is layout. Escapes always stay literal.
        cases = [
            ("'a\u2028    b'", "a\u2028b"),
            ('"a \u2029 \tb"', "a\u2029b"),
            ("'it''s\u2028   fine\\here'", "it's\u2028fine\\here"),
            ("'one\x85  two\x85 \x85three'", "one two\nthree"),
            ('"a\x85\u2028b\u2029\x85c"', "a\u2028b\u2029\nc"),
            ('"a\\L   b\\P   c\\N  d"', "a\u2028   b\u2029   c\x85  d"),
            ('"a\\t \u2028   \\t\\u0020b"', "a\t\u2028\t b"),
            ("'a\u2028\n  b'", "a\u2028\nb"),
            ('"a\\\u2028   b"', "ab"),
            ("'start\u2029  \u2028   end'", "start\u2029\u2028end"),
            ("!!str 'a\u2028   b'", "a\u2028b"),
        ]
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "in.yaml"
            for i, (token, expected) in enumerate(cases):
                src.write_text("rows: [&x " + token + ", *x]\n")
                for j, exe in enumerate((GO, RUST)):
                    with self.subTest(i=i, exe=exe):
                        out = src.with_name(f"out{i}-{j}.json")
                        subprocess.run([exe, "config", "conv", "-i", src, "-o", out],
                                       env=ENV, capture_output=True, timeout=5, check=True)
                        self.assertEqual(json.loads(out.read_bytes()), {"rows": [expected] * 2})

    def test_yaml_separator_alias_keys(self):
        for sep in ("\x85", "\u2028", "\u2029"):
            line = 'v: "a\\' + sep + '  b"\n'
            for i, body in enumerate((line + "*k: world\n", "*k: world\n" + line)):
                with tempfile.TemporaryDirectory() as folder:
                    src = Path(folder) / "in.yaml"
                    src.write_text("name: &k hello\n" + body + "other: '*k: text'\n")
                    for j, exe in enumerate((GO, RUST)):
                        with self.subTest(sep=ord(sep), order=i, exe=exe):
                            out = src.with_name(f"out{j}.json")
                            subprocess.run([exe, "config", "conv", "-i", src, "-o", out],
                                           env=ENV, capture_output=True, timeout=5, check=True)
                            self.assertEqual(json.loads(out.read_bytes()), {
                                "name": "hello", "hello": "world", "v": "ab", "other": "*k: text",
                            })

    def test_yaml_indentation_tabs(self):
        cases = [
            ("\tkey: 1", None), ("\ufeff \tkey: 2", None), ("\n\t\ufeffkey: v", None),
            ("# intro\n\tkey: v", None), ("---\n \tkey: 1", None), ("\t# note\nkey: 1", None),
            ("key:\n \tchild: v", None), ("key: []\n  \t# note", None),
            ("key: a\n\t\nother: 2", None), ("key: a\n \t\nother: 2", {"key": "a", "other": 2}),
            ("key: [\n\titem]", {"key": ["item"]}), ("key: {\n\tx: 2}", {"key": {"x": 2}}),
            ("key: 'a\n\tb'", {"key": "a b"}), ("key: a\n  \tb", {"key": "a b"}),
            ("key: |2\n  \ttext", {"key": "\ttext\n"}),
            ("# intro\n\t# more\nkey: 3", {"key": 3}),
            ("key: 1\n---\n\tfoo: 2", None), ("key: 1\n...\n\tfoo: 2", None),
            ("key: 1\n---\nfoo: 2\n\tx: 3", {"key": 1}),
            ("key: [x\n\t]", None), ("key: [x,\n\ty]", {"key": ["x", "y"]}),
            ("key: {x: abc\n\t}", None), ("{key: abc\n\tdef}", {"key": "abc def"}),
            ("# first\n\t\n\t# second\nkey: 1", {"key": 1}),
            ("#" + "a" * 600 + "\n\t# next\nkey: 1", {"key": 1}),
            ("\ufeff# first\n\t# next\nkey: 1", {"key": 1}),
            ("# first" + " " * 600 + "\n\t# next\nkey: 1", {"key": 1}),
            ("# first\n" + " " * 512 + "\t# next\nkey: 1", None),
            ("key:\n- a\n \ttext", {"key": ["a text"]}),
        ]
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "input.yaml"
            for i, (text, expected) in enumerate(cases):
                src.write_text(text + "\n", encoding="utf-8")
                for idx, binary in enumerate((GO, RUST)):
                    with self.subTest(text=text, binary=binary):
                        out = src.with_name(f"{i}-{idx}.json")
                        result = subprocess.run([binary, "config", "conv", "-i", src, "-o", out],
                                                timeout=5, capture_output=True, env=ENV)
                        self.assertEqual(result.returncode, int(expected is None), result.stderr)
                        self.assertEqual(out.exists(), expected is not None)
                        if out.exists():
                            self.assertEqual(json.loads(out.read_bytes()), expected)

    def test_yaml_block_comments(self):
        cases = [
            ("key: |2\n # note", {"key": ""}),
            ("key: |\n  \n # note", {"key": ""}),
            ("name: &k ok\nkey: |2\n # note\n*k: 2\n", {"name": "ok", "key": "", "ok": 2}),
            ("name: &k ok\nkey: |2\n # note\nv: \"a\\\u2028  b\"\n*k: 2\n",
             {"name": "ok", "key": "", "ok": 2, "v": "ab"}),
            ("key: |2\n  # note", {"key": "# note"}),
            ("key: |2+\n\n # note\nother: 1\n", {"key": "\n", "other": 1}),
            ("key: >-3\n  # note\nother: 1\n", {"key": "", "other": 1}),
            ("key: |2\n # note\n  text\n", None), ("key: >2\n text\n", None),
            ("key: |2\u2028 # note\u2028other: true\n", {"key": "", "other": True}),
            ("x: |2\n # first\ny: >+4\n   # second\n", {"x": "", "y": ""}),
            ("nested:\n  key: |3\n    # note\n  second: ok\n", {"nested": {"key": "", "second": "ok"}}),
            ("key: 'a |2\n # note'\n", {"key": "a |2 # note"}),
        ]
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "in.yml"
            for i, (text, expected) in enumerate(cases):
                src.write_text(text)
                for n, binary in enumerate((GO, RUST)):
                    with self.subTest(text=text, binary=binary):
                        out = src.with_name(f"{i}-{n}.json")
                        proc = subprocess.run([binary, "config", "conv", "-i", src, "-o", out],
                                              timeout=5, capture_output=True, env=ENV)
                        self.assertEqual(proc.returncode, int(expected is None), proc.stderr)
                        self.assertEqual(out.exists(), expected is not None)
                        if out.exists():
                            self.assertEqual(json.loads(out.read_bytes()), expected)

    def test_yaml_block_end_of_file(self):
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "input.yaml"
            for i, style in enumerate(("|", "|+", "|-", "|2", ">", ">2+", ">-")):
                for n, (body, expected) in enumerate((
                        ("text", "text"), ("text  ", "text  "), ("text\n", "text\n"),
                        ("first\n  last", "first last" if style.startswith(">") else "first\nlast"))):
                    src.write_text(f"first: |\n  other\nlast: &s {style} # end\n  {body}")
                    for k, binary in enumerate((GO, RUST)):
                        with self.subTest(style=style, text=body, binary=binary):
                            out = src.with_name(f"{i}-{n}-{k}.json")
                            subprocess.run([binary, "config", "conv", "-i", src, "-o", out],
                                           env=ENV, check=True, timeout=5, capture_output=True)
                            self.assertEqual(json.loads(out.read_bytes()), {
                                "first": "other\n", "last": expected.rstrip("\n") if "-" in style else expected,
                            })
            for i, (tail, value) in enumerate((("|+ # end", ""), ("|+\n  ", ""),
                                               (">2+\n ", ""), (">+\n \n  ", "\n"),
                                               ("|2+\n   \t", " \t"), (">2\n   ", " "),
                                               ("|+\n  \u2028  ", "\u2028"), (">+\n  \u2029  ", "\u2029"),
                                               ("|+\r\u0085  ", "\n"), ("!<tag:yaml.org,2002:str> >+\n  ", ""),
                                               ("\n  |+\n  ", ""), ("\n  >+\n  \u2029  ", "\u2029"),
                                               ("!<tag:yaml.org,2002:str>\n  >+\n  ", ""),
                                               (">\n  >hello", ">hello"), ("|\n  |test", "|test"))):
                src.write_text("last: " + tail)
                for k, binary in enumerate((GO, RUST)):
                    with self.subTest(tail=tail, binary=binary):
                        out = src.with_name(f"empty-{i}-{k}.json")
                        subprocess.run([binary, "config", "conv", "-i", src, "-o", out],
                                       env=ENV, check=True, timeout=5, capture_output=True)
                        self.assertEqual(json.loads(out.read_bytes()), {"last": value})
            src.write_text("plugins:\n  - type: sequence\n    args:\n"
                           "      - exec: black_hole 192.0.2.81\n    tag: |\n      main")
            for binary in (GO, RUST):
                result = resolve(binary, [], [("example.test", 1)], settings=dict(include=[str(src)]))
                self.assertEqual(result[0][-1][-1], socket.inet_aton("192.0.2.81"))

    def test_yaml_block_tab_indentation(self):
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "in.yaml"
            for style, explicit in (("|", False), (">-", False), ("|2", True), (">+2", True)):
                for sep in ("\n", "\x85", "\u2028", "\u2029"):
                    for prefix in ("x: ", '"key |2 #": ', "x: !!str ", "? "):
                        for first, needs_digit in (("\ttext", True), ("\n  \ttext", True),
                                                   ("a\ttext", False), ("a\n  \ttext", False)):
                            text = f"{prefix}{style} # |3\n  {first}{sep}  b\n"
                            if prefix == "? ":
                                text += ": 1\n"
                            src.write_text(text)
                            with self.subTest(text=text):
                                outputs = []
                                for binary in (GO, RUST):
                                    dest = src.with_suffix(".json")
                                    proc = subprocess.run([binary, "config", "conv", "-i", src, "-o", dest],
                                                          env=ENV, capture_output=True, timeout=5)
                                    self.assertEqual(proc.returncode == 0, explicit or not needs_digit,
                                                     (binary, proc.stderr))
                                    if not proc.returncode:
                                        outputs.append(json.loads(dest.read_bytes()))
                                    dest.unlink(missing_ok=True)
                                if outputs:
                                    self.assertEqual(*outputs)
            for style, ok in (("|-", False), ("|2-", True)):
                src.write_text(f"plugins:\n  - type: hosts\n    tag: {style}\n      \tname\n")
                for binary in (GO, RUST):
                    res = subprocess.run([binary, "config", "check", "-c", src], cwd=folder,
                                         env=ENV, capture_output=True, timeout=5)
                    self.assertEqual(res.returncode == 0, ok, (binary, res.stderr))

    def test_yaml_block_tab_continuations(self):
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "in.yaml"
            for style in ("|", ">2+"):
                for sep in ("\n", "\u2028"):
                    for spaces in (0, 1, 2, 3):
                        for tail in ("", "# note", "text"):
                            text = f"x: {style}\n  a{sep}{' ' * spaces}\t{tail}\ny: 1\n"
                            src.write_text(text)
                            with self.subTest(text=text):
                                outputs = []
                                for binary in (GO, RUST):
                                    dest = src.with_suffix(".json")
                                    proc = subprocess.run([binary, "config", "conv", "-i", src, "-o", dest],
                                                          env=ENV, capture_output=True, timeout=5)
                                    self.assertEqual(proc.returncode == 0, spaces >= 2, proc.stderr)
                                    outputs.append(json.loads(dest.read_bytes()) if spaces >= 2 else None)
                                    dest.unlink(missing_ok=True)
                                self.assertEqual(*outputs)

    def test_yaml_unicode_block_keys(self):
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "in.yaml"
            for sep in ("\x85", "\u2028", "\u2029"):
                for style in ("|", ">-", "|2-", ">+2"):
                    for prefix, indent in (("", ""), ("data:\n  ", "  "), ("data:\n  - ", "    ")):
                        first = "    a" if "2" in style else "  a"
                        src.write_text(f"{prefix}? {style}\n{indent}{first}{sep}{indent}  b\n{indent}: 1\n")
                        with self.subTest(sep=sep, style=style, prefix=prefix):
                            results = []
                            for binary in (GO, RUST):
                                dest = src.with_suffix(".json")
                                subprocess.run([binary, "config", "conv", "-i", src, "-o", dest],
                                               env=ENV, capture_output=True, timeout=5, check=True)
                                results.append(json.loads(dest.read_bytes()))
                                dest.unlink()
                            self.assertEqual(*results)
            # A literal block key written by Go after a sequence dash.
            data = {"rows": [{"x\u2028\n": 1}, {"x\u2029\n": 2}]}
            source = src.with_suffix(".json")
            source.write_text(json.dumps(data))
            src.unlink()
            subprocess.run([GO, "config", "conv", "-i", source, "-o", src],
                           env=ENV, capture_output=True, timeout=5, check=True)
            for i, binary in enumerate((GO, RUST)):
                dest = src.with_name(f"back{i}.json")
                subprocess.run([binary, "config", "conv", "-i", src, "-o", dest],
                               env=ENV, capture_output=True, timeout=5, check=True)
                self.assertEqual(json.loads(dest.read_bytes()), data)

    def test_yaml_unicode_separator_layout(self):
        values = [" x\u2028", " x\u2029", "x\u2028y", "x\u2029y", "\u2028", "\u2029",
                  "x\u2028\u2029y", "it's\u2028here", "a \u2029b", "a\u2028 b"]
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "in.json"
            data = {"data": values, "nested": [{v: v} for v in values]}
            src.write_text(json.dumps(data))
            outputs = []
            for i, writer in enumerate((GO, RUST)):
                out = src.with_name(f"out{i}.yaml")
                subprocess.run([writer, "config", "conv", "-i", src, "-o", out],
                               env=ENV, capture_output=True, timeout=5, check=True)
                outputs.append(out.read_bytes())
                for j, reader in enumerate((GO, RUST)):
                    with self.subTest(writer=writer, reader=reader):
                        back = src.with_name(f"back{i}-{j}.json")
                        subprocess.run([reader, "config", "conv", "-i", out, "-o", back],
                                       env=ENV, capture_output=True, timeout=5, check=True)
                        self.assertEqual(json.loads(back.read_bytes()), data)
            self.assertEqual(*outputs)

    def test_yaml_mixed_break_output(self):
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "in.json"
            for sep in ("\u2028", "\u2029"):
                texts = [f"a{sep}b\n", f"x\n{sep}", f"x\nz{sep}", f"x{sep}\n",
                         f"a\n{sep} b", f"a{sep}\n\tb", f"x\n\n{sep}", f"z{sep}x\ny", "a\u2028b\n\u2029"]
                for data in ({"a": texts, "b": [{v: v} for v in texts], "z": "end"},
                             {v: v for v in [*texts, sep + "\n", sep + "\nx", "\n" + sep + "x",
                                             " x\n" + sep, sep + "\tb\n", "\n" + sep + sep]},
                             {"last": "a\nb" + sep}):
                    src.write_text(json.dumps(data))
                    outputs = []
                    for i, writer in enumerate((GO, RUST)):
                        out = src.with_name(f"out{i}.yaml")
                        subprocess.run([writer, "config", "conv", "-i", src, "-o", out],
                                       env=ENV, capture_output=True, timeout=5, check=True)
                        outputs.append(out.read_bytes())
                        for reader in (GO, RUST):
                            with self.subTest(writer=writer, reader=reader, sep=repr(sep)):
                                back = src.with_name("back.json")
                                subprocess.run([reader, "config", "conv", "-i", out, "-o", back],
                                               env=ENV, capture_output=True, timeout=5, check=True)
                                self.assertEqual(json.loads(back.read_bytes()), data)
                                back.unlink()
                        out.unlink()
                    self.assertEqual(*outputs)

    def test_yaml_output_string_roundtrip(self):
        # Some indentation indicators emitted by go-yaml in a sequence
        # make its own reader reject or change the original scalar.
        values = ["\ufeffxé中", "\ufeff\u00a0#é", "\n# text", "\nbar", "\n\nnext", "\t\nbar", " first\n second", "\n\tfirst",
                  "x\u2028y", "x\u2029y", "a\r\nb", "a\n  ", "a \nb", "\u2028\nx", " x\u2029\ny", "a\nb\n\n", "\n", "\n\n"]
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "in.json"
            data = {"data": values, "nested": [{"a": v, "b": [v]} for v in values]}
            src.write_text(json.dumps(data))
            out = src.with_name("out.yaml")
            subprocess.run([RUST, "config", "conv", "-i", src, "-o", out],
                           env=ENV, capture_output=True, timeout=5, check=True)
            for j, binary in enumerate((GO, RUST)):
                with self.subTest(binary=binary):
                    back = src.with_name(f"back{j}.json")
                    subprocess.run([binary, "config", "conv", "-i", out, "-o", back],
                                   env=ENV, capture_output=True, timeout=5, check=True)
                    self.assertEqual(json.loads(back.read_bytes()), data)

    def test_toml_output_bytes(self):
        cases = [
            ("json", b'{"z": [1, 1e-10, 1e20, 5e-324, -0.0], "b":true, "a": "text"}'),
            ("yaml", b"a: [1, {c: 2, b: [1,2]}]\nb: [{}, {c: d}]\nz: [true]\nc: {a: {b: c}}"),
            ("yaml", b"d: [2020-01-01, 2020-02-02]\nb: !!binary /w==\ns: '2020-01-01'"),
            ("toml", b"z=1.0\n[list]\nclock=12:45:56.0100\n[[rows]]\nx=12:34\ny=1979-05-27T07:32:00Z"),
            ("toml", b"s='literal'\nf=[1e-21, 1e-6, 1e7, 1e21, inf, -inf, nan, -0.0]"),
            ("env", b"RAW=\xc3\xa9\xff\nQUOTED=\"a\\nb\"\nA.B='\\\\hello'"),
            ("json", json.dumps({"a": ["a'b", 'a"b', "\\", "🤔", "\x7f", "a\nb",
                                     "".join(map(chr, range(32)))], "ab": "x", "a b": "y",
                                 "0": {"x'y": "\t"}, "nest": [{"a.b": [], "é": {"m n": 2}}]}).encode()),
            ("yaml", b"a..b: one\n.a: two\nz: [[], {}, [true], [1,2], {n: null, y: [1, 2]}]"),
            ("yaml", b"plugins:\n - type: sequence\n   args: [{exec: accept}, {exec: return}]\n"
                     b" - tag: test\n   type: hosts\n   args: {entries: ['test 192.0.2.1']}"),
            ("json", b'{"b": [], "a": {}, "c": null, "x": [{}, {"a":null}]}'),
        ]
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for ext, data in cases:
                with self.subTest(ext=ext, data=data):
                    src = root / ("in." + ext)
                    src.write_bytes(data)
                    outputs = []
                    for i, binary in enumerate((GO, RUST)):
                        dest = root / f"out{i}.toml"
                        run = subprocess.run([binary, "config", "conv", "-i", src, "-o", dest],
                                             env=dict(ENV, TZ="UTC"), capture_output=True, timeout=5)
                        self.assertEqual(run.returncode, 0, run.stderr)
                        outputs.append(dest.read_bytes())
                        dest.unlink()
                    self.assertEqual(*outputs)
            for data in (b"x: [null]", b"x: 9223372036854775808"):
                for binary in (GO, RUST):
                    src = root / "in.yaml"
                    src.write_bytes(data)
                    dest = root / "invalid.toml"
                    run = subprocess.run([binary, "config", "conv", "-i", src, "-o", dest],
                                         env=ENV, capture_output=True, timeout=5)
                    self.assertNotEqual(run.returncode, 0)
                    self.assertEqual(dest.read_bytes(), b"")
                    dest.unlink()

    def test_toml_numeric_bounds(self):
        samples = ["9223372036854775807", "-9223372036854775808", "9223372036854775808",
                   "-9223372036854775809", "0x7fffffffffffffff", "0x8000000000000000"]
        for raw in samples:
            for extra in ("", 'endpoint="127.0.0.1:53"\n', 'clock=12:34:56.00\n'):
                for binary in (GO, RUST):
                    with self.subTest(binary=binary, raw=raw, extra=extra), tempfile.TemporaryDirectory() as d:
                        path, out = Path(d) / "in.toml", Path(d) / "out.json"
                        path.write_text(extra + f"n={raw}\n")
                        p = subprocess.run([binary, "config", "conv", "-i", path, "-o", out],
                                           capture_output=True, env=ENV, timeout=4)
                        n = int(raw, 0)
                        if -(2**63) <= n < 2**63:
                            self.assertEqual(p.returncode, 0, p.stderr)
                            self.assertEqual(json.loads(out.read_bytes())["n"], n)
                        else:
                            self.assertNotEqual(p.returncode, 0)

    def test_toml_datetime_load(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "in.toml"
            for value in ("2026-01-01", "03:04:05", "2026-01-01T01:02:03", "2026-01-01T01:02:03Z"):
                for quoted in (True, False):
                    token = json.dumps(value) if quoted else value
                    path.write_text(f'[[plugins]]\ntype="hosts"\ntag={token}\n')
                    for binary in (GO, RUST):
                        with self.subTest(binary=binary, token=token):
                            p = subprocess.run([binary, "config", "check", "-c", path],
                                               capture_output=True, env=ENV, timeout=4)
                            self.assertEqual(p.returncode == 0, quoted, p.stderr)

    def test_yaml_timestamp_load(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "in.yaml"
            for tag, ok in [
                ("2026-12-01", False), ("'2026-12-01'", True), ("!!str 2026-12-01", True),
                ("2024-2-29T0:1:2Z", False), ("2025-2-29", True),
                ("2026-11-14T01:02:03", True), ("2026-11-14 01:02:03", False),
                ('!!timestamp "2026-12-01"', False), ("!!timestamp never", False),
            ]:
                path.write_text(f"plugins: [{{type: hosts, tag: {tag}}}]\n")
                for binary in (GO, RUST):
                    with self.subTest(tag=tag, binary=binary):
                        p = subprocess.run([binary, "config", "check", "-c", path],
                                           capture_output=True, env=dict(ENV, TZ="UTC"), timeout=4)
                        self.assertEqual(p.returncode == 0, ok, p.stderr)

    def test_yaml_timestamp_conversion(self):
        import tomllib
        raw = """2026-1-1: key
date: &date 2026-12-1
repeat: *date
*date : *date
keys: {*date : *date}
block: !!timestamp |-
  2026-12-1
quoted: '2026-12-01T00:00:00Z'
list:
- 2024-02-29
- 2025-2-29
- 2026-1-2t3:4:5.0100+05:30
- 2026-01-02T03:04:05.123456789123-07:15
- 2026-1-2 3:4:5,050
- 2026-1-2T3:4:5-00:00
- 2026-01-01T01:02:03
- 2026-01-01T01:02:03z
- 2026-01-01 01:02:03Z
- !!timestamp "2026-1-1"
- !<tag:yaml.org,2002:timestamp> 2026-1-2
- !!str 2026-12-1
- '2026-12-1'
- 2026-12-1.example
- |-
  2026-12-1
nested: &base {value: 2026-12-1, text: '2026-12-01T00:00:00Z'}
merged: {<<: *base, text: '2026-12-1'}
"""
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "in.yaml"
            src.write_text(raw)
            def convert(binary, source, name):
                out = src.with_name(name)
                p = subprocess.run([binary, "config", "conv", "-i", source, "-o", out],
                                   capture_output=True, env=dict(ENV, TZ="UTC"), timeout=4)
                self.assertEqual(p.returncode, 0, p.stderr)
                return out
            for ext in ("json", "env", "toml", "yaml"):
                with self.subTest(ext=ext):
                    def result(binary, name):
                        out = convert(binary, src, f"{name}.{ext}")
                        if ext == "toml":
                            return tomllib.loads(out.read_text())
                        if ext == "yaml":
                            # Reading back as env distinguishes typed timestamps
                            # from strings with the same RFC3339 spelling.
                            out = convert(GO, out, f"again-{name}.env")
                        if ext == "json":
                            return json.loads(out.read_text())
                        return sorted(out.read_text().splitlines())
                    reference = result(GO, "go")
                    self.assertEqual(result(RUST, "rs"), reference)
                    if ext == "json":
                        self.assertEqual(reference["date"], "2026-12-01T00:00:00Z")
                        self.assertEqual(reference["list"][2], "2026-01-02T03:04:05.01+05:30")
                        self.assertEqual(reference["list"][-1], "2026-12-1")

    def test_yaml_local_time_text(self):
        stamps = ["2026-01-03T01:02:03.456" + s for s in ("Z", "+00:00", "-00:00", "+08:00",
                  "-04:00", "-05:00", "+05:30", "+01:00")]
        stamps += [s.replace("-01-03", "-07-03") for s in stamps]
        # These two local times are equal but fall on opposite sides of the DST change.
        stamps += ["2026-11-01T01:30:00-04:00", "2026-11-01T01:30:00-05:00"]
        values = "[" + ", ".join(stamps) + "]"
        samples = [
            ("yaml", "items: " + values + "\nlocal: &t 2026-01-03T01:02:03+08:00\n"
                     "copy: *t\nref: [{*t: x}]\nquoted: '2026-01-03T01:02:03+08:00'\n"),
            ("toml", "items = " + values + "\n"),
        ]
        for zone in ("UTC", "Asia/Shanghai", "America/New_York", "Europe/London", "Asia/Kolkata",
                     "ABC-5:30", "CST-8", "EST5EDT", "US/Eastern", ":Asia/Shanghai", "Asia/Calcutta"):
            for fmt, text in samples:
                with tempfile.TemporaryDirectory() as folder:
                    src = Path(folder) / ("in." + fmt)
                    src.write_text(text)
                    for target in ("json", "toml", "yaml", "env", "dotenv"):
                        with self.subTest(zone=zone, fmt=fmt, target=target):
                            results = []
                            for i, binary in enumerate((GO, RUST)):
                                dest = src.with_name(f"out{i}.{target}")
                                subprocess.run([binary, "config", "conv", "-i", src, "-o", dest],
                                               capture_output=True, env=dict(ENV, TZ=zone),
                                               timeout=5, check=True)
                                results.append(dest.read_bytes())
                            self.assertEqual(*results)

    def test_yaml_timestamp_zones(self):
        for zone, normalized in [("+24:00", "+2400"), ("-23:60", "-2400"), ("+24:60", "+2500")]:
            for binary in (GO, RUST):
                with self.subTest(zone=zone, binary=binary), tempfile.TemporaryDirectory() as d:
                    src = Path(d) / "in.yml"
                    src.write_text(f"t: 2026-12-01T00:00:00{zone}\n")
                    for ext in ("json", "env"):
                        out = src.with_suffix("." + ext)
                        p = subprocess.run([binary, "config", "conv", "-i", src, "-o", out],
                                           capture_output=True, env=dict(ENV, TZ="UTC"), timeout=4)
                        if ext == "json":
                            self.assertNotEqual(p.returncode, 0)
                        else:
                            self.assertEqual(p.returncode, 0, p.stderr)
                            self.assertEqual(out.read_text().strip(), f"T=2026-12-01 00:00:00 {normalized} {normalized}")

    def test_yaml_numeric_scalars(self):
        samples = (
            "00 010 -010 08 -09 09 00_18 +012 0xFF -0X11 0b11 0o12 0O12 1_000 0_100 "
            "1.0 0.1 .2 +.1 0.00 1e2 1.0e+2 1_2.3_4 1_2e+3 01.2 08.3 0.1_23 0Xf 1. "
            "1.2.3 true True TrUe TRUE false fAlSe FALSE null Null NULL NuLL yes Yes YES "
            "no No NO off Off OFF on On ON y Y n N 1:30 192.0.2.1 2001:db8::1 1/2 . -foo +bar "
            "abc foo.bar 1_2_ 1__2 .5_0 ._1 .1_ 1_.0 1e_2 1_e1 0x_F 0_xF -_8 0b+100 "
            "0b-10 0o-5 1e999 -1e999 18446744073709551615 +18446744073709551615 "
            "18446744073709551616 -9223372036854775809 12345678901234567890123 "
            "012345678901234567890 001233456701234567012345670 0x10000000000000000"
        ).split()
        items = samples + [f"'{s}'" for s in samples]
        src = "prefix: 中文\r\nvalues:\r\n" + "".join(f"  - {s}\r\n" for s in items)
        src += ("refs: &refs {val: &n 08, str: !!str 08, tagged: !!float 1_2.0, integer: !!int 12_}\n"
                "nested: {<<: *refs, copy: *n, literal: \"08\"}\nblock: |-\n  1_2.3_4\n")
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            path = root / "in.yaml"
            path.write_bytes(src.encode())
            def convert(binary, source, output):
                p = subprocess.run([binary, "config", "conv", "-i", source, "-o", output],
                                   capture_output=True, env=ENV, timeout=5)
                self.assertEqual(p.returncode, 0, p.stderr)
                return output
            def read(path):
                return json.loads(path.read_bytes(), parse_int=float)
            reference = read(convert(GO, path, root / "go.json"))
            self.assertEqual(reference["values"][len(samples):], samples)
            self.assertEqual(reference["nested"], dict(val=8, copy=8, str="08", literal="08", tagged=12, integer=12))
            self.assertEqual(reference["block"], "1_2.3_4")
            rust_json = convert(RUST, path, root / "rust.json")
            actual = read(rust_json)
            for out in (rust_json, root / "go.json"):
                self.assertEqual(json.loads(out.read_bytes())["values"][samples.index("18446744073709551615")],
                                 2**64 - 1)
            # Dump again to distinguish numeric zero and one from booleans.
            self.assertEqual(json.dumps(actual, sort_keys=True), json.dumps(reference, sort_keys=True))
            saved = convert(RUST, path, root / "rust.yml")
            restored = read(convert(GO, saved, root / "restored.json"))
            self.assertEqual(json.dumps(restored, sort_keys=True), json.dumps(reference, sort_keys=True))

    def test_yaml_numeric_roundtrip_types(self):
        numbers = ("[1, 1.0, -0, -0.0, 999999, 999999.0, -999999.0, 1000000, 1000000.0, "
                   "-1000000.0, 1e7, 9007199254740992, 9999.5]")
        for ext, raw in [("json", '{"a":' + numbers + '}'), ("yaml", "a: " + numbers),
                         ("toml", "a = " + numbers)]:
            with self.subTest(ext=ext), tempfile.TemporaryDirectory() as folder:
                src = Path(folder) / ("input." + ext)
                src.write_text(raw + "\n")
                outputs = []
                for i, binary in enumerate((GO, RUST)):
                    out = src.with_name(f"{i}.yaml")
                    back = src.with_name(f"{i}.toml")
                    for exe, inp, dest in [(binary, src, out), (GO, out, back)]:
                        subprocess.run([exe, "config", "conv", "-i", inp, "-o", dest],
                                       env=ENV, capture_output=True, timeout=5, check=True)
                    outputs.append(back.read_bytes())
                self.assertEqual(*outputs)

    def test_yaml_numeric_keys(self):
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "in.yml"
            src.write_text("&a 01: *a\n&other 1: *other\nnull: ignored\n012: root\n08: other\n&root 001: *root\nnumber: &n 09\n*n : alias\n"
                           "refs: [{&k 012: *k}, {&b True: *b}, {*n : *n}]\n"
                           "key: [{012: oct, 08: dec, 0xff: hex, 1e8: exp, "
                           ".5: half, 1000000000000000.25: tie, true: yes, ~: null-key, '09': literal}]\n")
            for index, binary in enumerate((GO, RUST)):
                out = src.with_name(f"answer{index}.json")
                p = subprocess.run([binary, "config", "conv", "-i", src, "-o", out],
                                   capture_output=True, env=ENV, timeout=4)
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertEqual(json.loads(out.read_bytes()), {
                    "01": 1, "1": 1, "001": 1, "number": 9, "09": "alias", "refs": [{"10": 10}, {"true": True}, {"9": 9}],
                    "012": "root", "08": "other", "key": [{"10": "oct", "8": "dec", "255": "hex",
                    "100000000": "exp", "0.5": "half", "1000000000000000.2": "tie", "true": "yes", "": "null-key", "09": "literal"}]})

    def test_yaml_numeric_tags(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "in.yml"
            for value, ok in [
                ("!!int 08", False), ("!!int 1_2", True), ("!!float 08", True),
                ("!!float 9223372036854775807", True), ("!!float 9223372036854775808", False),
                ("!!float 0x8000000000000000", False), ('!!float "9223372036854775808"', False),
                ("!!float 18446744073709551616", True), ('!!float "1_2.0"', True),
                ("!!float 1e999", False), ("!!float 0x10000000000000000", False),
                ("!!float +.nan", False), ("!!float .nan", True), ("!!float -.Inf", True),
                ("!!int 18446744073709551615", True), ("!!int 18446744073709551616", False),
            ]:
                path.write_text(f"plugins: [{{type: hosts, tag: {value}}}]\n")
                for binary in (GO, RUST):
                    with self.subTest(value=value, binary=binary):
                        p = subprocess.run([binary, "config", "check", "-c", path],
                                           capture_output=True, env=ENV, timeout=4)
                        self.assertEqual(p.returncode == 0, ok, p.stderr)

    def test_yaml_numeric_blocks(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "in.yaml"
            for end in ("\n", "\r\n"):
                for tag, style, raw, expected in (("!!int", "|-", "1", 1), ("!!float", ">-", "1_2.5", 12.5)):
                    text = (f"plugins:\n- type: hosts\n  tag: {tag} {style}\n    {raw}\n  args: {{}}\n"
                            f"- type: hosts\n  tag: {tag} {style}\n    3\n- type: hosts\n  tag: last\n")
                    path.write_bytes(text.replace("\n", end).encode())
                    for binary in (GO, RUST):
                        with self.subTest(binary=binary, end=end, tag=tag), tempfile.TemporaryDirectory() as d:
                            output = Path(d) / "out.json"
                            p = subprocess.run([binary, "config", "check", "-c", path],
                                               capture_output=True, env=ENV, timeout=4)
                            self.assertEqual(p.returncode, 0, p.stderr)
                            p = subprocess.run([binary, "config", "conv", "-i", path, "-o", output],
                                               capture_output=True, env=ENV, timeout=4)
                            self.assertEqual(p.returncode, 0, p.stderr)
                            plugins = json.loads(output.read_bytes())["plugins"]
                            self.assertEqual([v["tag"] for v in plugins], [expected, 3, "last"])
                            self.assertEqual(plugins[0]["args"], {})

    def test_json_output_bytes(self):
        cases = [
            ("json", r'{"z":[1.0,-0,-0.0,1e-6,1e-7,1e16,1e20,1e21,1.23e19,5e-324],"a": { "y": 1,"b":2 }}'),
            ("json", r'{"n":[9007199254740993,-9007199254740993,9223372036854775807,18446744073709551615]}'),
            ("json", r'{"html":"<&> \u2028\u2029", "k<>&": ["\\u003c", "\u0001", "é", "字"]}'),
            ("json", r'{"n":["x",{"z":"<>","t":[[],{},null],"a":0.0000009999999999999997}]}'),
            ("yaml", 'n: [1.0, -0.0, 1e-6, 1e-7, 1e20, 1e21, 18446744073709551615]\na: "&"'),
            ("toml", 'z = [1.0, -0.0, 1e-6, 1e-7, 1e20, 1e21, 9223372036854775807]\na = "<"'),
            ("env", 'z.key=hello\na="<&>"\n'),
        ]
        for ext, raw in cases:
            with self.subTest(ext=ext, raw=raw), tempfile.TemporaryDirectory() as folder:
                src = Path(folder) / f"in.{ext}"
                src.write_text(raw + "\n")
                actual = []
                for n, binary in enumerate((GO, RUST)):
                    out = src.with_name(f"{n}.json")
                    p = subprocess.run([binary, "config", "conv", "-i", src, "-o", out],
                                       env=ENV, capture_output=True, timeout=5)
                    self.assertEqual(p.returncode, 0, p.stderr)
                    actual.append(out.read_bytes())
                self.assertEqual(*actual)
        with tempfile.TemporaryDirectory() as folder:
            templates = []
            for n, binary in enumerate((GO, RUST)):
                path = Path(folder) / f"{n}.json"
                subprocess.run([binary, "config", "gen", path], check=True, env=ENV,
                               capture_output=True, timeout=5)
                templates.append(path.read_bytes())
            self.assertEqual(*templates)

    @unittest.skipUnless(sys.maxsize > 2**32, "64-bit Go int and uint")
    def test_json_integer_limits(self):
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "limits.json"
            for n in (2**53 + 1, 2**63 - 1024, 2**63 - 1, 2**63, 2**63 + 2048,
                      2**64 - 2048, 2**64 - 1, 2**64, -(2**63), -(2**63) - 2048, 1e30, -1e30):
                plugins = [
                    dict(type="sleep", args=dict(duration=n)),
                    dict(type="forward", args=dict(upstreams=[dict(addr="127.0.0.1", idle_timeout=n)])),
                    dict(type="cache", args=dict(size=1, lazy_cache_ttl=n)),
                ]
                for plugin in plugins:
                    src.write_text(json.dumps({"plugins": [plugin]}))
                    for binary in (GO, RUST):
                        with self.subTest(binary=binary, n=n, kind=plugin["type"]):
                            p = subprocess.run([binary, "config", "check", "-c", src],
                                               capture_output=True, env=ENV, timeout=5)
                            self.assertEqual(p.returncode, 0, p.stderr)

    @unittest.skipUnless(sys.maxsize > 2**32, "Go int width")
    def test_yaml_unsigned_integer_fields(self):
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "wide.yaml"
            for n in ("9223372036854775808", "0xffffffffffffffff"):
                for kind, key, signed in [("cache", "dump_interval", True), ("cache", "lazy_cache_ttl", True),
                                          ("reverse_lookup", "ttl", True), ("sleep", "duration", False)]:
                    for quoted in (False, True):
                        raw = f'"{n}"' if quoted else n
                        src.write_text(f"plugins: [{{type: {kind}, args: {{{key}: {raw}}}}}]\n")
                        for binary in (GO, RUST):
                            with self.subTest(binary=binary, kind=kind, key=key, raw=raw):
                                p = subprocess.run([binary, "config", "check", "-c", src], env=ENV,
                                                   capture_output=True, timeout=5)
                                self.assertEqual(p.returncode, int(quoted and signed), p.stderr)
                                out = src.with_suffix(".json")
                                subprocess.run([binary, "config", "conv", "-i", src, "-o", out], env=ENV,
                                               capture_output=True, timeout=5, check=True)
                                self.assertEqual(json.loads(out.read_bytes())["plugins"][0]["args"][key],
                                                 n if quoted else int(n, 0))
                                out.unlink()

    @unittest.skipUnless(sys.maxsize > 2**32, "Go int width")
    def test_forward_concurrent_width(self):
        with tempfile.TemporaryDirectory() as folder:
            for ext in ("yaml", "toml"):
                src = Path(folder) / ("wide." + ext)
                for strategy in ("race", "round_robin"):
                    cases = [("2147483648", strategy == "race"), ("-2147483649", True),
                             (str(2**63 - 1), strategy == "race"), (str(-2**63), True),
                             ('"9223372036854775808"', False)]
                    if ext == "yaml":
                        cases += [("9223372036854775808", True), ("18446744073709551615", True),
                                  ("0xffffffffffffffff", True), ('"0xffffffffffffffff"', False)]
                    if platform.machine() in ("amd64", "x86_64"):
                        prefix = "." if ext == "yaml" else ""
                        cases += [(n, True) for n in (prefix + "inf", "-" + prefix + "inf", prefix + "nan")]
                    for raw, ok in cases:
                        if ext == "yaml":
                            src.write_text("plugins:\n  - type: forward\n    args:\n"
                                           "      upstreams: [{addr: '127.0.0.1:53'}]\n"
                                           f"      strategy: {strategy}\n      concurrent: {raw}\n")
                        else:
                            src.write_text("[[plugins]]\ntype = 'forward'\n[plugins.args]\n"
                                           "upstreams = [{addr = '127.0.0.1:53'}]\n"
                                           f"strategy = '{strategy}'\nconcurrent = {raw}\n")
                        for binary in (GO, RUST):
                            with self.subTest(ext=ext, strategy=strategy, raw=raw, binary=binary):
                                p = subprocess.run([binary, "config", "check", "-c", src], env=ENV,
                                                   capture_output=True, timeout=5)
                                self.assertEqual(p.returncode, 0 if ok else 1, p.stderr)

    @unittest.skipUnless(platform.machine() in ("amd64", "x86_64"), "Go amd64 float conversion")
    def test_nonfinite_integer_options(self):
        with tempfile.TemporaryDirectory() as folder:
            for ext, numbers in (("yaml", [".inf", "-.Inf", ".nan"]), ("toml", ["inf", "-inf", "nan"])):
                src = Path(folder) / ("limits." + ext)
                for number in numbers:
                    for kind, key, ok in (("sleep", "duration", True), ("cache", "dump_interval", True),
                                          ("cache", "lazy_cache_ttl", True), ("reverse_lookup", "ttl", True),
                                          ("rate_limiter", "burst", True), ("rate_limiter", "mask4", True),
                                          ("rate_limiter", "mask6", True), ("ecs_handler", "mask4", False),
                                          ("cache", "nxdomain_ttl", False), ("sleep", "duration", False)):
                        raw = f'"{number}"' if kind == "sleep" and not ok else number
                        if ext == "yaml":
                            src.write_text(f"plugins:\n  - type: {kind}\n    args: {{{key}: {raw}}}\n")
                        else:
                            src.write_text(f'[[plugins]]\ntype = "{kind}"\nargs.{key} = {raw}\n')
                        for binary in (GO, RUST):
                            with self.subTest(ext=ext, plugin=kind, field=key, raw=raw, binary=binary):
                                p = subprocess.run([binary, "config", "check", "-c", src], env=ENV,
                                                   capture_output=True, timeout=5)
                                self.assertEqual(p.returncode, 0 if ok else 1, p.stderr)
                    if ext == "yaml":
                        src.write_text(f"plugins: [{{type: sleep, tag: delay, args: {{duration: {number}}}}}]\n")
                    else:
                        src.write_text(f'[[plugins]]\ntype = "sleep"\ntag = "delay"\nargs.duration = {number}\n')
                    for binary in (GO, RUST):
                        with self.subTest(ext=ext, number=number, binary=binary):
                            result = resolve(binary, [sequence("main", "$delay", "reject 3")],
                                             [("timing.test", 1)], settings={"include": [str(src)]})
                            self.assertEqual(result[0][0] & 15, 3)

    @unittest.skipUnless(platform.machine() in ("amd64", "x86_64"), "Go amd64 float conversion")
    def test_json_duration_runtime(self):
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "limits.json"
            for n, expected in [(2**63 - 1, 1), (2**63 + 2048, 3), (2**64 - 1, 1)]:
                plugins = [
                    dict(type="sleep", tag="delay", args=dict(duration=n)),
                    sequence("primary", "$delay", "reject 1"),
                    sequence("secondary", "reject 3"),
                    dict(type="fallback", tag="choose", args=dict(
                        primary="primary", secondary="secondary", threshold=150)),
                    sequence("main", "$choose"),
                ]
                src.write_text(json.dumps({"plugins": plugins}))
                for binary in (GO, RUST):
                    with self.subTest(binary=binary, n=n):
                        result = resolve(binary, [], [("timing.test", 1)], settings={"include": [str(src)]})
                        self.assertEqual(result[0][0] & 15, expected)

    @unittest.skipUnless(platform.machine() in ("amd64", "x86_64"), "Go amd64 float conversion")
    def test_json_flush_interval(self):
        for n, expected in [
            (0, True), (1, False), (-1, False), (0.5, True), (-0.1, True),
            (999999.9, False), (1000000.0, True), (1000000.1, True),
            (2**53 + 1, True), (2**63 - 1024, True), (2**63 - 1, False),
            (2**63, False), (2**64 - 1, False), (1e30, False),
        ]:
            with self.subTest(n=n), tempfile.TemporaryDirectory() as folder:
                src = Path(folder) / "config.json"
                src.write_text(json.dumps({"log": {"buffer": {"flush_interval": n}}}))
                for binary in (GO, RUST):
                    p = subprocess.run([binary, "config", "check", "-c", src],
                                       capture_output=True, env=ENV, timeout=5)
                    self.assertEqual(p.returncode == 0, expected, (binary, p.stderr))

    def test_json_large_numeric_tag(self):
        for raw, resolved in [
            ("9007199254740993", "9007199254740992"),
            ("-9007199254740993", "-9007199254740992"),
            ("9223372036854775807", "9223372036854776000"),
            ("18446744073709551615", "18446744073709552000"),
            ("-9223372036854775808", "-9223372036854776000"),
        ]:
            for binary in (GO, RUST):
                with self.subTest(binary=binary, raw=raw), tempfile.TemporaryDirectory() as folder:
                    src = Path(folder) / "input.json"
                    for tag in (raw, resolved):
                        src.write_text(json.dumps({"plugins": [
                            {"type": "hosts", "tag": int(raw)}, sequence("main", "$" + tag)]}))
                        p = subprocess.run([binary, "config", "check", "-c", src],
                                           env=ENV, capture_output=True, timeout=5)
                        self.assertEqual(p.returncode == 0, tag == resolved, p.stderr)
                    for suffix in ("json", "yaml"):
                        out = src.with_name("output." + suffix)
                        subprocess.run([binary, "config", "conv", "-i", src, "-o", out],
                                       env=ENV, check=True, capture_output=True, timeout=5)
                        back = src.with_name(suffix + ".json")
                        subprocess.run([GO, "config", "conv", "-i", out, "-o", back],
                                       env=ENV, check=True, capture_output=True, timeout=5)
                        value = json.loads(back.read_bytes())["plugins"][0]["tag"]
                        self.assertEqual(value, int(resolved))

    def test_json_input_decoding(self):
        cases = [
            (br'{"s":"x\ud800y"}', {"s": "x�y"}),
            (br'{"s":"\ud800\ud83d\ude00\udfff"}', {"s": "�😀�"}),
            (br'{"s":"\uD800\uD800\udc00\uDC00"}', {"s": "�𐀀�"}),
            (br'{"s":"\\uD800 \\\udfff"}', {"s": "\\uD800 \\�"}),
            (br'{"t\udc00":"\udbff\udfff"}', {"t�": "\U0010ffff"}),
            (b'{"s":"\xf0\x90\x80\xff"}', {"s": "����"}),
            (b'{"s":"\xed\xa0\x80\xe2\x82"}', {"s": "�����"}),
            (b'{"s":"\xff\\ud800\\u4e2d"}', {"s": "��中"}),
            (br'{"s":"\u0074","s":2}', {"s": 2}),
            (br'{"\u0073":"one","s":"two"}', {"s": "two"}),
            (br'{"m":{"a":1},"m":{"b":2}}', {"m": {"b": 2}}),
            (br'{"s":[{"v":1,"v":2},null],"s2":true,"s2":null}', {"s": [{"v": 2}, None]}),
            (br'{"m":"\ud800\uZ000"}', None),
            (br'{"s":"\uDC00\q"}', None),
            (b'{"s":"\xff\n"}', None),
            (b'{"s":\xff}', None),
            (br'{"s":1e999,"s":"ok"}', None),
            (br'{"s":true} {}', None),
        ]
        for raw, expected in cases:
            for binary in (GO, RUST):
                with self.subTest(binary=binary, raw=raw), tempfile.TemporaryDirectory() as folder:
                    src, dest = Path(folder) / "input.json", Path(folder) / "out.json"
                    src.write_bytes(raw)
                    p = subprocess.run([binary, "config", "conv", "-i", src, "-o", dest],
                                       env=ENV, capture_output=True, timeout=5)
                    if expected is None:
                        self.assertNotEqual(p.returncode, 0, p.stderr)
                        self.assertFalse(dest.exists())
                    else:
                        self.assertEqual(p.returncode, 0, p.stderr)
                        self.assertEqual(json.loads(dest.read_bytes()), expected)

    def test_json_literal_keys(self):
        key = "$serde_json::private::rawvalue"
        for raw, expected in [
            (br'{"$serde_json::private::RawValue":"{}"}', {key: "{}"}),
            (br'{"\u0024serde_json::private::RawValue":"[]"}', {key: "[]"}),
            (br'{"nested":{"$serde_json::private::RawValue":"{}"}}', {"nested": {key: "{}"}}),
            (br'{"$serde_json::private::RawValue":"[1,2]","x":1}', {key: "[1,2]", "x": 1}),
        ]:
            for binary in (GO, RUST):
                with self.subTest(binary=binary, raw=raw), tempfile.TemporaryDirectory() as folder:
                    src, dest = Path(folder) / "input.json", Path(folder) / "out.json"
                    src.write_bytes(raw)
                    p = subprocess.run([binary, "config", "check", "-c", src],
                                       env=ENV, capture_output=True, timeout=5)
                    self.assertNotEqual(p.returncode, 0)
                    p = subprocess.run([binary, "config", "conv", "-i", src, "-o", dest],
                                       env=ENV, capture_output=True, timeout=5)
                    self.assertEqual(p.returncode, 0, p.stderr)
                    self.assertEqual(json.loads(dest.read_bytes()), expected)

    def test_json_input_runtime(self):
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "included.json"
            src.write_bytes(br'{"plugins":[{"tag":"local\ud800","type":"unknown","type":"hosts",'
                            br'"args":{"entries":["json.test 192.0.2.1"],"entries":["json.test 192.0.2.41"]}},'
                            b'{"tag":"main","type":"sequence","args":[{"exec":"$local\xff"}]}]}')
            for binary in (GO, RUST):
                with self.subTest(binary=binary):
                    p = subprocess.run([binary, "config", "check", "-c", src],
                                       env=ENV, capture_output=True, timeout=5)
                    self.assertEqual(p.returncode, 0, p.stderr)
                    result = resolve(binary, [], [("json.test", 1)], settings={"include": [str(src)]})
                    self.assertEqual(result[0][-1][-1], socket.inet_aton("192.0.2.41"))

    def test_nonfinite_config_json(self):
        for ext, template, numbers in (
            ("yaml", "rows: [{{v: {}}}]", [".inf", "+.Inf", "-.INF", ".NaN"]),
            ("toml", "rows = [{{v = {}}}]", ["inf", "+inf", "-inf", "nan"]),
        ):
            for number in numbers:
                for binary in (GO, RUST):
                    with self.subTest(binary=binary, ext=ext, number=number), tempfile.TemporaryDirectory() as d:
                        path = Path(d) / f"in.{ext}"
                        out = Path(d) / "out.json"
                        path.write_text(template.format(number) + "\n")
                        p = subprocess.run([binary, "config", "conv", "-i", path, "-o", out],
                                           capture_output=True, env=ENV, timeout=4)
                        self.assertNotEqual(p.returncode, 0)
                        self.assertEqual(out.read_bytes(), b"")

    def test_yaml_document_boundary(self):
        for raw, expected in [
            ("name: first\n---\nname: second\n", {"name": "first"}),
            ("! --- plugins: []\nnext: 2", {"--- plugins": [], "next": 2}),
            ("---\nname: first\n...\n---\nname: second\n", {"name": "first"}),
            ("---\n---\nname: ignored\n", {}),
            ("first: 08\r\n---\r\ninvalid: [\r\n", {"first": 8}),
            ("date: 2026-1-1\n---\nvalue: !!timestamp invalid\n", {"date": "2026-01-01T00:00:00Z"}),
            ("a: &b {n: 1_2}\nk: {<<: *b}\n...\nbad data", {"a": {"n": 12}, "k": {"n": 12}}),
            ("text: |-\n  x\n  ---\n  ...\n---\nvalue: 2\n", {"text": "x\n---\n..."}),
            ('text: "inside --- here ... 终"\n---\nvalue: 2\n', {"text": "inside --- here ... 终"}),
            ("bad: [\n---\nok: 123", None),
            ("bad: !!int not-a-number\n---\nok: 123", None),
        ]:
            for binary in (GO, RUST):
                with self.subTest(binary=binary, raw=raw), tempfile.TemporaryDirectory() as folder:
                    src, out = Path(folder) / "test.yml", Path(folder) / "out.json"
                    src.write_bytes(raw.encode())
                    p = subprocess.run([binary, "config", "conv", "-i", src, "-o", out],
                                       capture_output=True, env=ENV, timeout=4)
                    if expected is None:
                        self.assertNotEqual(p.returncode, 0)
                    else:
                        self.assertEqual(p.returncode, 0, p.stderr)
                        self.assertEqual(json.loads(out.read_bytes()), expected)

    def test_yaml_document_lookahead(self):
        cases = [
            ("---\nfoo\nbar: 1", False), ("---\nfoo\n\tbar: 1", False),
            ("...\nfoo\n  bar: 1", False), ("...\n---\nfoo\nbar: 1", True),
            ("---\nfoo\n# note\nbar: 1", True), ("--- x: 1", False),
            ("---\n'abc", False), ('---\n"bad\\q"', False), ("...\n@name", False),
            ("---\n%unrecognized", False), ("---\n*unused", True),
            ("---\na: @name", True), ("---\na: 'abc", True), ("---\na: [", True),
            ("---\n[x, @bad]", True), ("---\n{x: 'bad}", True), ("...\n---\n[ @bad]", True),
            ("---\n[ @bad]", False), ("---\n[", True), ("---\n['ok', @bad]", True),
            ("---\n[|]", False), ("---\n{>}", False), ("---\n[!<bad]", False),
            ("---\n& [a]", False), ("---\n&x! [a]", False), ("---\n!<bad [a]", False),
            ("---\n] @bad", False), ("...\n---\n] @bad", True), ("...\n---\n!!str @hi", True),
            ("--- ---\nfoo\nbar: a", False), ("---\n ---\n@bad", True),
            ("---\n!foo%ZZ [a]", False), ("---\n!<%ZZ> text", False),
            ("---\n&x |0", False), ("---\n&x >bad", False),
            ("...\n---\n%YAML\t1.1", True), ("...\n---\n%YAML invalid", False),
            ("---\n&x %YAML 1.1", False), ("---\n&x\n%YAML 1.1", True),
            ("...\n---\n  %YAML 1.1", False), ("---\n!tag %TAG !e! tag:test", False),
            ("---\n[\n%YAML 1.1", True), ("---\n&x - item", False),
            ("---\n[&x!]", False), ("---\n[\"a\\q\"]", False), ("---\n" + "[" * 2048, True),
        ]
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "in.yaml"
            for i, (tail, ok) in enumerate(cases):
                src.write_text("key: first\n" + tail + "\n")
                for idx, binary in enumerate((GO, RUST)):
                    with self.subTest(tail=tail, binary=binary):
                        out = src.with_name(f"{i}-{idx}.json")
                        res = subprocess.run([binary, "config", "conv", "-i", src, "-o", out],
                                             env=ENV, capture_output=True, timeout=5)
                        self.assertEqual(res.returncode, int(not ok), res.stderr)
                        self.assertEqual(out.exists(), ok)
                        if ok:
                            self.assertEqual(json.loads(out.read_bytes()), {"key": "first"})

    def test_yaml_document_controls(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "test.yml"
            for suffix, ok in [
                ("---\x00bad", False), ("---\nkey: \x01bad", False),
                ("...\n# \x7f", False), ("...\n# \x9f", False),
                ("---\n# \ufffe", False), ("---\n# \uffff", False),
                ("---\n# \t\x85\xa0中文", True), ('---\nk: "\\x01"', True),
                ("---\n#" + "x" * 200000 + "\x01", False),
            ]:
                path.write_bytes(("plugins: []\n" + suffix + "\n").encode())
                for binary in (GO, RUST):
                    with self.subTest(suffix=suffix[-20:], binary=binary):
                        p = subprocess.run([binary, "config", "check", "-c", path],
                                           capture_output=True, env=ENV, timeout=4)
                        self.assertEqual(p.returncode == 0, ok, p.stderr)

    def test_config_unicode_bom(self):
        with tempfile.TemporaryDirectory() as folder:
            text = "log: {level: info}\r\nnote: '你好😀'\r\n"
            cases = [("yaml", text.encode("utf-8-sig"), True),
                     ("toml", b"\xef\xbb\xbf[log]\nlevel='info'\n", False),
                     ("toml", b"[log]\nlevel='info'\n", True),
                     ("json", b'\xef\xbb\xbf{"log":{"level":"info"}}', False)]
            for enc in ("utf-16-le", "utf-16-be"):
                prefix = "\ufeff".encode(enc)
                for raw, ok in [
                    (prefix, True), (prefix + text.encode(enc), True),
                    (text.encode(enc), False),
                    (prefix + text.encode(enc) + b"\x00", False),
                    (prefix + ("a: \ud800").encode(enc, "surrogatepass"), False),
                    (prefix + ("a: \udc00").encode(enc, "surrogatepass"), False),
                    (prefix + ("a: \ud800a").encode(enc, "surrogatepass"), False),
                    (prefix + ("a: \x7f").encode(enc), False),
                    (prefix + ("a: ok\n---\n\x00").encode(enc), False),
                    (prefix + ("a: ok\n---\nb: []").encode(enc), True),
                    (prefix + ("a: &val 012\nb: *val").encode(enc), True),
                ]:
                    cases.append(("yaml", raw, ok))
                cases.append(("toml", prefix + "x=1".encode(enc), False))
                cases.append(("json", prefix + "{}".encode(enc), False))
            for idx, (ext, raw, ok) in enumerate(cases):
                with self.subTest(idx=idx, ext=ext):
                    src = Path(folder) / f"test.{ext}"
                    src.write_bytes(raw)
                    outputs = []
                    for i, binary in enumerate((GO, RUST)):
                        dst = Path(folder) / f"out{idx}-{i}.json"
                        r = subprocess.run([binary, "config", "conv", "-i", src, "-o", dst],
                                           env=ENV, timeout=5, capture_output=True)
                        self.assertEqual(r.returncode == 0, ok, (binary, r.stderr))
                        self.assertEqual(dst.exists(), ok)
                        if ok:
                            outputs.append(dst.read_bytes())
                    if ok:
                        self.assertEqual(*outputs)

    def test_yaml_interior_bom(self):
        bom = "\ufeff"
        data = ("first: 1\n\ufeffkey: \ufefftrue\narray: [\ufeff3, \ufeffnull]\n"
                "map: {\ufeffx: \ufeff2026-12-01}\nsource: &s \ufefffoo\ncopy: *s\n"
                "block: |\n  \ufefftext\nquote: '\ufeffword'\n")
        expected = {"first": 1, bom + "key": bom + "true", "array": [bom + "3", bom + "null"],
                    "map": {bom + "x": bom + "2026-12-01"}, "source": bom + "foo",
                    "copy": bom + "foo", "block": bom + "text\n", "quote": bom + "word"}
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "input.yaml"
            for enc in ("utf-8", "utf-8-sig", "utf-16-le", "utf-16-be"):
                prefix = bom if enc.startswith("utf-16") else ""
                original = (prefix + data).encode(enc)
                src.write_bytes(original)
                for idx, binary in enumerate((GO, RUST)):
                    with self.subTest(encoding=enc, binary=binary):
                        dst = Path(folder) / f"{enc}-{idx}.json"
                        subprocess.run([binary, "config", "conv", "-i", src, "-o", dst],
                                       check=True, env=ENV, timeout=5, capture_output=True)
                        self.assertEqual(json.loads(dst.read_bytes()), expected)
                        self.assertEqual(src.read_bytes(), original)
            src.write_text("# comment\n\ufeffplugins: []\n")
            for binary in (GO, RUST):
                proc = subprocess.run([binary, "config", "check", "-c", src], env=ENV,
                                      capture_output=True, timeout=5)
                self.assertEqual(proc.returncode, 1, proc)
            src.write_text("plugins:\n- type: sequence\n  tag: \ufefflocal\n  args:\n"
                           "  - exec: black_hole 192.0.2.82\n- type: sequence\n  tag: main\n"
                           "  args:\n  - exec: $\ufefflocal\n")
            for binary in (GO, RUST):
                answers = resolve(binary, [], [("example.test", 1)], settings=dict(include=[str(src)]))
                self.assertEqual(answers[0][-1][-1], socket.inet_aton("192.0.2.82"))

    def test_yaml_bom_after_comments(self):
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "input.yaml"
            for i, prefix in enumerate(("\n", "# comment\n", "\ufeff# note\r\n",
                                        " # x\u2028", "\r", "\u0085", "\u2029", "#\ufeff\n")):
                src.write_text(prefix + "\ufeffkey: v\nother: true\n", encoding="utf-8")
                for idx, binary in enumerate((GO, RUST)):
                    with self.subTest(prefix=prefix, binary=binary):
                        dst = Path(folder) / f"{i}-{idx}.json"
                        subprocess.run([binary, "config", "conv", "-i", src, "-o", dst],
                                       check=True, env=ENV, timeout=5, capture_output=True)
                        self.assertEqual(json.loads(dst.read_bytes()), {"\ufeffkey": "v", "other": True})

    def test_yaml_duplicate_bom(self):
        # go-yaml v3.0.6 checks the start of its buffer at column zero.
        # Never update the input file, even for these nonstandard documents.
        cases = [
            ("log: {level: info}\r\nnote: x\r\n", {"log": {"level": "info"}, "ote": "x"}),
            ("first: 1\nsecond: 2", {"first": 1, "econd": 2}),
            ("first: []\n中文: x\n😀ok: x", {"first": [], "文": "x", "ok": "x"}),
            ("first: 1\n second: 2", {"first": 1, "second": 2}),
            ("first: []\n\nsecond: x", {"first": [], "second": "x"}),
            ("first: 1\n\nsecond: x", {"first": 1, "econd": "x"}),
            ("a: 1\nb: 2", None), ("---\nfirst: x", None),
            ("a: 1\n\x01b: x", None),
            ("first: \"a\nbc\"\nsecond: d", {"first": "a bc", "econd": "d"}),
            ("\ufefffirst: 1\nsecond: 2", {"\ufefffirst": 1, "econd": 2}),
            ("# " + "x" * 512 + "\nsecond: 2", {"second": 2}),
            ("# first\n#second\nthird: ok", {"hird": "ok"}),
            ("first: \"a\"\n\nsecond: 2", {"first": "a", "second": 2}),
            ("first: [abc\ndef]\nsecond: 2", {"first": ["abc def"], "econd": 2}),
            ("first: |\n\n  body\nsecond: 2", {"first": "\nbody\n", "econd": 2}),
            ("first: >+\n\nsecond: 2", {"first": "\n", "econd": 2}),
            ("first: |2+\n\n second: 2", {"first": "\n", "second": 2}),
            ("first: |\n  # text\n\n  body\nsecond: 2", {"first": "# text\n\nbody\n", "econd": 2}),
            ("first: |2+\n\n  body\n", None), ("first: >2\n\n  body\n", None),
            ("first: 1\nsecond: |2+\n\n third: 2", {"first": 1, "econd": "\n", "third": 2}),
            ("first: |\n" + "\n" * 600 + "  body\n second: 2", {"first": "\n" * 600 + "body\n", "second": 2}),
            ("first: 1\n\tsecond: 2", None), ("first: 1\n# note\nlast: 2", None),
            ("first: 'a\nbc" + "x" * 600 + "'\n second: 2", {"first": "a bc" + "x" * 600, "second": 2}),
        ]
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "test.yaml"
            for enc in ("utf-8", "utf-16-le", "utf-16-be"):
                for i, (text, expected) in enumerate(cases):
                    raw = ("\ufeff\ufeff" + text).encode(enc)
                    src.write_bytes(raw)
                    for k, binary in enumerate((GO, RUST)):
                        with self.subTest(encoding=enc, binary=binary, case=i):
                            dst = Path(folder) / f"{enc}-{i}-{k}.json"
                            result = subprocess.run([binary, "config", "conv", "-i", src, "-o", dst],
                                                    env=ENV, timeout=5, capture_output=True)
                            self.assertEqual(result.returncode, int(expected is None), result.stderr)
                            self.assertEqual(dst.exists(), expected is not None)
                            if dst.exists():
                                self.assertEqual(json.loads(dst.read_bytes()), expected)
                            self.assertEqual(src.read_bytes(), raw)

    def test_yaml_duplicate_bom_runtime(self):
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "include.yaml"
            for enc in ("utf-8", "utf-16-le", "utf-16-be"):
                src.write_bytes(("\ufeff\ufefflog: {level: info}\nXplugins:\n  - type: sequence\n"
                                 "    tag: main\n    args:\n      - exec: black_hole 192.0.2.83\n").encode(enc))
                for binary in (GO, RUST):
                    answers = resolve(binary, [], [("example.test", 1)], settings=dict(include=[str(src)]))
                    self.assertEqual(answers[0][-1][-1], socket.inet_aton("192.0.2.83"))

    def test_yaml_utf16_runtime(self):
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "include.yml"
            config = dict(plugins=[sequence("main", "black_hole 192.0.2.11")])
            for enc in ("utf-16-le", "utf-16-be"):
                src.write_bytes(("\ufeff# 你好😀\n" + json.dumps(config)).encode(enc))
                for binary in (GO, RUST):
                    with self.subTest(encoding=enc, binary=binary):
                        result = resolve(binary, [], [("a.test", 1)], settings=dict(include=[str(src)]))
                        self.assertEqual(result[0][-1][-1], socket.inet_aton("192.0.2.11"))

    def test_yaml_large_text_runtime(self):
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "hosts.yml"
            base = ("plugins:\n  - type: hosts\n    tag: local\n    args:\n      entries:\n"
                    + "".join(f"        - a{i}.test 192.0.2.1\n" for i in range(4096))
                    + "        - 'quoted.test 192.0.2.2'\n"
                    + '        - "escaped.test 192.0.2.\\u0033"\n')
            for tail, ok in [("", True), ("log: {level: info, production: false}\n", True),
                             ("log: {level: info, level: warn}\n", False)]:
                src.write_text(base + tail)
                for binary in (GO, RUST):
                    with self.subTest(binary=binary, tail=tail):
                        p = subprocess.run([binary, "config", "check", "-c", src],
                                           capture_output=True, env=ENV, timeout=5)
                        self.assertEqual(p.returncode == 0, ok, p.stderr)
                        if ok:
                            queries = [(name + ".test", 1) for name in ("a0", "a4095", "quoted", "escaped")]
                            results = resolve(binary, [sequence("main", "$local")], queries,
                                              settings=dict(include=[str(src)]))
                            self.assertEqual([r[-1][-1] for r in results],
                                             [socket.inet_aton(f"192.0.2.{i}") for i in (1, 1, 2, 3)])

    def test_yaml_document_runtime(self):
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "test.yaml"
            src.write_text("""plugins:
  - type: sequence
    tag: main
    args:
      - exec: black_hole 192.0.2.1
---
plugins:
  - type: sequence
    tag: main
    args:
      - exec: black_hole 192.0.2.2
""")
            for binary in (GO, RUST):
                with self.subTest(binary=binary):
                    p = subprocess.run([binary, "config", "check", "-c", src],
                                       capture_output=True, env=ENV, timeout=4)
                    self.assertEqual(p.returncode, 0, p.stderr)
                    result = resolve(binary, [], [("a.test", 1)], settings=dict(include=[str(src)]))
                    self.assertEqual(result[0][-1][-1], socket.inet_aton("192.0.2.1"))

    def test_yaml_collection_tags(self):
        # Only scalar nodes use a scalar tag to select their type.
        cases = [
            ("!!str {plugins: []}", True),
            ("plugins: !!map []", True),
            ("plugins: !!str\n  - type: hosts\n    tag: local", True),
            ("plugins: !!int [!!bool {type: hosts, tag: local}]", True),
            ("plugins: !!null [!!binary {type: hosts, tag: local}]", True),
            ("plugins: !!seq [!!map {type: hosts, tag: local}]", True),
            ("plugins: &list !!str [&item !!int {type: hosts, tag: local}]", True),
            ("plugins: !!timestamp [!!int {<<: !!bool {type: hosts}, tag: local}]", True),
            ("plugins: !!str [{type: hosts, args: !!seq {entries: !!float ['x.test 192.0.2.1']}}]", True),
            ("plugins: !!binary [{type: hosts, tag: local, tag: second}]", False),
            ("plugins: !!int [{type: hosts, tag: !!int never}]", False),
            ("%TAG !g! tag:yaml.org,2002:\n---\nplugins: !g!int [!g!bool {type: hosts}]", True),
            ("log: !!str\n  level: info\nplugins: []", True),
            ("%YAML 1.1\n---\nplugins: []", True),
            ("%YAML 1.2\n---\nplugins: []", False),
            ("plugins: []\n...\n%YAML 1.2\n---\nplugins: []", True),
            ("# %YAML 1.2\nplugins: [{type: hosts, tag: '%YAML 1.2'}]", True),
        ]
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "test.yml"
            for index, (text, valid) in enumerate(cases):
                src.write_text(text + "\n")
                results = []
                for i, binary in enumerate((GO, RUST)):
                    dest = src.with_name(f"out{index}-{i}.json")
                    for args in [("check", "-c", src), ("conv", "-i", src, "-o", dest)]:
                        with self.subTest(case=index, binary=binary, cmd=args[0]):
                            result = subprocess.run([binary, "config", *args], env=ENV,
                                                    capture_output=True, timeout=5)
                            self.assertEqual(result.returncode == 0, valid, result.stderr)
                    if valid:
                        results.append(json.loads(dest.read_bytes()))
                if valid:
                    self.assertEqual(*results, text)

    def test_yaml_scalar_tags(self):
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "values.yml"
            src.write_text("""%TAG !eg! tag:example.com,2026:
---
! 08: number
! false: boolean
! &key 09: *key
empty_nodes: [[! , 1], [1, ! ], [! ], [! &n , *n], [&f ! , *f], [! "", ! , 1]]
custom: [!local 012, !eg!name true, !<tag:example.com,2026:string> false, !custom null,
         !local ~, !local 1_2e2, !custom "123", !local 2026-12-01, !local 0xff]
empty: !custom
merge: {!local <<: kept}
extra: {!!str <<: literal}
non_specific: [! 08, ! false, ! 1_2.0, ! 2026-1-2, ! "012", ! 'true', ! null]
inherited: {! <<: {type: hosts}}
collection: !local [012, false]
aliases: [&a !local 012, *a, !n &b false, *b]
other: [!!merge 012, !!seq 08, !!map true, !!str 123, !!binary YWJj]
""")
            for index, binary in enumerate((GO, RUST)):
                out = src.with_name(f"answer{index}.json")
                p = subprocess.run([binary, "config", "conv", "-i", src, "-o", out],
                                   capture_output=True, env=ENV, timeout=4)
                self.assertEqual(p.returncode, 0, p.stderr)
                item = json.loads(out.read_bytes())
                self.assertEqual((item["08"], item["false"], item["09"]), ("number", "boolean", 9))
                self.assertEqual(item["empty_nodes"], [[None, 1], [1, None], [None], [None, None],
                                                       [None, None], ["", None, 1]])
                self.assertEqual(item["custom"], ["012", "true", "false", "null", "~", "1_2e2",
                                                   "123", "2026-12-01", "0xff"])
                self.assertEqual(item["empty"], "")
                self.assertEqual(item["merge"], {"<<": "kept"})
                self.assertEqual(item["extra"], {"<<": "literal"})
                self.assertEqual(item["non_specific"], [8, False, 12, "2026-01-02T00:00:00Z", "012", "true", None])
                self.assertEqual(item["inherited"], {"type": "hosts"})
                self.assertEqual(item["collection"], [10, False])
                self.assertEqual(item["aliases"], ["012", "012", "false", "false"])
                self.assertEqual(item["other"], ["012", "08", "true", "123", "abc"])

    def test_yaml_binary_conversion(self):
        import tomllib
        raw = r"""bad: &raw !!binary /w==
copy: *raw
mixed: [!!binary YWJj, !!binary 4oI=, !!binary /w==, !!binary YR==, "B/w==", "Y/w=="]
block: !!binary |
  AP8=
multiline: !!binary |
  YWJj
  ZGVm
linebreaks: !!binary "Y\r\nQ=="
nest: &base {value: *raw, valid: !!binary YQ==}
merge: {<<: *base, valid: *raw}
empty: !!binary ""
date: 2026-12-01
"""
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "in.yaml"
            src.write_text(raw)
            def convert(program, source, name):
                out = src.with_name(name)
                p = subprocess.run([program, "config", "conv", "-i", source, "-o", out],
                                   capture_output=True, env=dict(ENV, TZ="UTC"), timeout=4)
                self.assertEqual(p.returncode, 0, p.stderr)
                return out
            for ext in ("json", "toml", "yaml", "env", "dotenv"):
                def result(binary, name):
                    out = convert(binary, src, f"{name}.{ext}")
                    if ext == "yaml":
                        out = convert(GO, out, f"again-{name}.env")
                    if ext == "json":
                        return json.loads(out.read_bytes())
                    if ext == "toml":
                        return tomllib.loads(out.read_text())
                    return sorted(out.read_bytes().splitlines())
                with self.subTest(ext=ext):
                    reference = result(GO, "go")
                    self.assertEqual(result(RUST, "rs"), reference)
                    if ext == "json":
                        self.assertEqual(reference["mixed"], ["abc", "��", "�", "a", "B/w==", "Y/w=="])
                    if ext == "env":
                        self.assertIn(b"BLOCK=\x00\xff", reference)
                        self.assertIn(b"MERGE_VALID=\xff", reference)

    def test_yaml_binary_key_conversion(self):
        for raw in ("!!binary 4oI=: !!binary /w==", "x: {!!binary /w==: sample}",
                    "x: [{!!binary QQD/: test}]",
                    "? &k !!binary /w==\n: label\ncopy: *k",
                    "raw: &k !!binary /w==\nx: {*k: label}",
                    "raw: &k !!binary 4oI=\n? *k\n: label\ncopy: *k",
                    "map: {&k !!binary 4oI=: v}\ncopy: [*k, *k, 'B4oI=']",
                    "raw: &k !!binary 4oI=\nbase: &b {*k: 1}\nmerged: {<<: *b, label: *k}"):
            with tempfile.TemporaryDirectory() as folder:
                src = Path(folder) / "in.yml"
                src.write_text(raw + "\n")
                for ext in ("json", "toml", "yaml", "env", "dotenv"):
                    with self.subTest(raw=raw, ext=ext):
                        results = []
                        for n, binary in enumerate((GO, RUST)):
                            dest = src.with_name(f"{n}.{ext}")
                            subprocess.run([binary, "config", "conv", "-i", src, "-o", dest],
                                           capture_output=True, env=ENV, timeout=5, check=True)
                            if ext == "yaml":
                                back = src.with_name(f"back{n}.env")
                                subprocess.run([GO, "config", "conv", "-i", dest, "-o", back],
                                               capture_output=True, env=ENV, timeout=5, check=True)
                                dest = back
                            results.append(dest.read_bytes())
                        self.assertEqual(*results)

    def test_yaml_binary_base64(self):
        for raw, ok in [('YQ==', True), ('YR==', True), ('YQ', False), ('YQ===', False),
                        ('"Y Q=="', False), ('"YQ== "', False), ('"YQ==\\t"', False),
                        ('"YQ==\\r\\n"', True), ('"YQ==\\nYQ=="', False)]:
            for binary in (GO, RUST):
                with self.subTest(binary=binary, raw=raw), tempfile.TemporaryDirectory() as folder:
                    src = Path(folder) / "in.yml"
                    src.write_text(f"plugins: [{{type: hosts, tag: !!binary {raw}}}]\n")
                    p = subprocess.run([binary, "config", "check", "-c", src],
                                       capture_output=True, env=ENV, timeout=4)
                    self.assertEqual(p.returncode == 0, ok, p.stderr)

    def test_yaml_binary_overridden(self):
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "in.yml"
            for bad in ("/w==", "4oI=", "broken"):
                default = "tag: &raw !!binary " + bad
                cfg = "plugins: [{<<: {" + default + "}, type: hosts, tag: local}]"
                for binary in (GO, RUST):
                    with self.subTest(binary=binary, bad=bad):
                        src.write_text(cfg + "\n")
                        p = subprocess.run([binary, "config", "check", "-c", src],
                                           capture_output=True, env=ENV, timeout=4)
                        self.assertEqual(p.returncode, 0, p.stderr)
                # Used binary settings must still be valid Rust strings,
                # including a reference to the ignored default elsewhere.
                for raw in (cfg.replace(", tag: local", ""),
                            cfg[:-1] + ", {type: hosts, tag: *raw}]"):
                    src.write_text(raw + "\n")
                    p = subprocess.run([RUST, "config", "check", "-c", src],
                                       capture_output=True, env=ENV, timeout=4)
                    self.assertNotEqual(p.returncode, 0)

    def test_yaml_duplicate_scalar_keys(self):
        cases = [
            ("m: {08: first, '08': last}", None),
            ('m: {01: first, "\\x30\\x31": last}', None),
            ("m: {!!str 01: first, 01: last}", None),
            ("m: {True: first, 'True': last}", None),
            ("m: {null: first, 'null': last}", None),
            ("m: {012: 1, 10: 2, name: foo, name: bar}", None),
            ("m: {0x10: a, 16: b}\napi: {http: a, http: b}", None),
            ("k: &key name\nm: {*key : a, *key : b}", None),
            ("m: {0.0: first, -0.0: last}", {"m": {"-0": "last"}}),
            ("m: {-0.0: first, 0.0: last}", {"m": {"0": "last"}}),
            ("m: {01: first, 1: last}", {"m": {"1": "last"}}),
            ("m: {1: first, 01: last}", {"m": {"1": "last"}}),
            ("m: {08: first, 8.0: last}", {"m": {"8": "last"}}),
            ("m: {0x10: first, 16: last}", {"m": {"16": "last"}}),
            ("m: {false: first, False: last}", {"m": {"false": "last"}}),
            ("m: [{01: 1, 1: 2}, {01: 3, 1: 4}]", {"m": [{"1": 2}, {"1": 4}]}),
            ("01: first\n1: last", {"01": "first", "1": "last"}),
            ("m: {<<: {01: a}, 1: b}", {"m": {"1": "b"}}),
            ("m: {01: a, 1: b, x: {a: 1}, y: {a: 2}}", {"m": {"1": "b", "x": {"a": 1}, "y": {"a": 2}}}),
        ]
        for raw, expected in cases:
            for binary in (GO, RUST):
                with self.subTest(binary=binary, raw=raw), tempfile.TemporaryDirectory() as folder:
                    src, dest = Path(folder) / "in.yaml", Path(folder) / "out.json"
                    src.write_text(raw + "\n")
                    p = subprocess.run([binary, "config", "conv", "-i", src, "-o", dest],
                                       capture_output=True, env=ENV, timeout=4)
                    if expected is None:
                        self.assertNotEqual(p.returncode, 0)
                    else:
                        self.assertEqual(p.returncode, 0, p.stderr)
                        self.assertEqual(json.loads(dest.read_bytes()), expected)

    def test_yaml_merge_key_types(self):
        cases = [
            ("<<: {out: {<<: {01: a, 1: b}}}", {"01": "a", "1": "b"}),
            ("out: {<<: {01: a, 1: b}, !!timestamp '2024-01-01': time}",
             {"1": "a", "2024-01-01 00:00:00 +0000 utc": "time"}),
            ("out: {<<: {!!timestamp '2024-01-01': time}}", {"2024-01-01": "time"}),
            ("out: {<<: {null: x, 01: a, 1: b}}", {"01": "a", "1": "b"}),
            ("out: {<<: {01: a, 1: b}, !custom name: x}", {"1": "a", "name": "x"}),
            ("out: {<<: {01: a, 1: b}, !!binary Zm9v: x}", {"1": "a", "foo": "x"}),
            ("out: {<<: {01: a, 1: b}, .inf: x}", {"1": "a", "+inf": "x"}),
            ("out: {<<: {!!int '010': a, 8: b}}", {"010": "a", "8": "b"}),
            ("out: {<<: {'<<': quote, other: good}}", {"other": "good"}),
            ("x: {&k <<: {a: b}}\nout: {*k : {c: d}}", {"<<": {"c": "d"}}),
            ("x: &k 2024-01-01\nout: {<<: {*k : v}}", {"2024-01-01": "v"}),
            ("&k 01: a\nout: {<<: {*k : v, 1: b}}", {"01": "v", "1": "b"}),
            ("out: {<<: {01: a, 1: b}}", {"01": "a", "1": "b"}),
            ("out: {<<: {01: a, 1: b}, other: x}", {"01": "a", "1": "b", "other": "x"}),
            ("out: {<<: {01: a, 1: b}, 2: x}", {"1": "a", "2": "x"}),
            ("out: {<<: {01: a, 1: b}, 1: local}", {"1": "local"}),
            ("out: {<<: {01: a, 1: b}, '1': local}", {"01": "a", "1": "local"}),
            ("base: &b {01: a, 1: b}\nout: [*b, {<<: *b}, {<<: *b, 2: c}]",
             [{"1": "b"}, {"01": "a", "1": "b"}, {"1": "a", "2": "c"}]),
            ("base: &b {01: a, 1: b}\nout: {<<: [*b, {1: c, 0x01: d}]}",
             {"01": "a", "1": "b", "0x01": "d"}),
            ("out: {<<: {08: first, 8.0: second, 1_0: ten}}",
             {"08": "first", "8": {"0": "second"}, "1_0": "ten"}),
            ("out: {<<: {0x10: a, 16: b, 010: c, 0o10: d}}",
             {"0x10": "a", "16": "b", "010": "c", "0o10": "d"}),
            ("x: &x {01: a, 1: b}\ny: &y {<<: *x, 1: local}\nout: {<<: *y}",
             {"01": "a", "1": "local"}),
            ('out: {!!merge "\\x3c\\x3c": {01: a, 1: b}}', {"01": "a", "1": "b"}),
        ]
        for raw, expected in cases:
            for binary in (GO, RUST):
                with self.subTest(binary=binary, raw=raw), tempfile.TemporaryDirectory() as folder:
                    src, dest = Path(folder) / "in.yml", Path(folder) / "out.json"
                    src.write_text("prefix: 多字节\n" + raw + "\n")
                    p = subprocess.run([binary, "config", "conv", "-i", src, "-o", dest],
                                       capture_output=True, env=ENV, timeout=4)
                    self.assertEqual(p.returncode, 0, p.stderr)
                    self.assertEqual(json.loads(dest.read_bytes())["out"], expected)

    def test_yaml_merge_overrides(self):
        cases = [
            ("01: local\n<<: {01: source}", {"01": "source"}),
            ("'01': local\n<<: {01: source}", {"01": "local"}),
            ("!!str 01: local\n<<: {01: source}", {"01": "local"}),
            ("!!int '01': local\n<<: {01: source}", {"01": "source"}),
            ("01: local\n<<: [{01: first}, {01: second}]", {"01": "first"}),
            ("key: &k 01\n*k : local\n<<: {01: source}", {"key": 1, "01": "source"}),
            ("TRUE: local\n<<: {TRUE: source}", {"true": "source"}),
            ("!!bool TRUE: local\n<<: {TRUE: source}", {"true": "source"}),
            ("2024-01-01: local\n<<: {2024-01-01: source}", {"2024-01-01": "source"}),
        ]
        for bad in ("!!int bad", "!!float bad", "!!bool bad", "!!timestamp bad",
                    "!!null bad", "!!binary broken", "{x: one, x: two}"):
            head = "plugins: [{<<: {tag: &bad " + bad + "}, type: hosts"
            cases.append((head + ", tag: local}]", {"plugins": [{"type": "hosts", "tag": "local"}]}))
            cases.append((head + "}]", None))
            cases.append((head + ", tag: local}]\nused: *bad", None))
        for raw, expected in cases:
            for binary in (GO, RUST):
                with self.subTest(binary=binary, raw=raw), tempfile.TemporaryDirectory() as folder:
                    src, dest = Path(folder) / "in.yml", Path(folder) / "out.json"
                    src.write_text(raw + "\n")
                    p = subprocess.run([binary, "config", "conv", "-i", src, "-o", dest],
                                       capture_output=True, env=ENV, timeout=4)
                    if expected is None:
                        self.assertNotEqual(p.returncode, 0)
                        self.assertFalse(dest.exists())
                    else:
                        self.assertEqual(p.returncode, 0, p.stderr)
                        self.assertEqual(json.loads(dest.read_bytes()), expected)

    def test_yaml_merge_conversion(self):
        samples = [
            ("base: &b {tag: base, type: hosts}\nmerged: {<<: *b, tag: actual}",
             {"tag": "actual", "type": "hosts"}),
            ("a: &a {left: 1, k: a}\nb: &b {right: 2, k: b}\nmerged: {<<: [*a, *b]}",
             {"left": 1, "right": 2, "k": "a"}),
            ("merged: {tag: local, <<: {tag: old, args: {entries: [a, b]}}}",
             {"tag": "local", "args": {"entries": ["a", "b"]}}),
            ("a: &a {Arg.X: 1}\nb: &b {<<: *a, Arg.Y: 2}\nmerged:\n  <<: *b\n  Arg.X: 3",
             {"arg": {"x": 3, "y": 2}}),
            ("a: &a {name: abc, id: 22}\nmerged: [{<<: *a}, {id: 3, <<: *a}]",
             [{"name": "abc", "id": 22}, {"name": "abc", "id": 3}]),
            ("merged: {'<<': text, other: 'x << y'}", {"<<": "text", "other": "x << y"}),
            ('merged: {"<<": {tag: unchanged}}', {"<<": {"tag": "unchanged"}}),
            ("merged: {<<: [{a: 1}, {a: 2, b: 3}], b: 5}", {"a": 1, "b": 5}),
            ("merged: {<<: {mode: off, number: 012, literal: '012', count: 1_024}}",
             {"mode": "off", "number": 10, "literal": "012", "count": 1024}),
            ("merged: {<<: {type: hosts}, <<: {type: bogus}}", None),
            ("merged: {'<<': abc, <<: {k: v}}", None),
            ('merged: {<<: {k: v}, "\\x3c\\x3c": abc}', None),
            (r'merged: {!!merge "\x3c\x3c": {type: hosts}, !!merge "\u003c\u003c": {type: bogus}}', None),
            ("merged: {<<: 1}", None), ("merged: {<<: [{name: ok}, bogus]}", None),
            ("merged: {<<: *missing}", None), ("merged: &m {<<: *m}", None),
            ("k: &k value\nmerged: {<<: *k}", None),
            ("l: &l [{a: b}]\nmerged: {<<: *l}", None),
            ("k: &k [1, 2]\nmerged: {<<: {*k : x}}", None),
            ("k: &k {f: val}\nmerged: {<<: {*k : x}}", None),
        ]
        for raw, expected in samples:
            for binary in (GO, RUST):
                with self.subTest(binary=binary, raw=raw), tempfile.TemporaryDirectory() as folder:
                    root = Path(folder)
                    src = root / "test.yaml"
                    src.write_text(raw + "\n")
                    def convert(program, path, out):
                        return subprocess.run([program, "config", "conv", "-i", path, "-o", out],
                                              capture_output=True, env=ENV, timeout=4)
                    out = root / "answer.json"
                    p = convert(binary, src, out)
                    if expected is None:
                        self.assertNotEqual(p.returncode, 0)
                        self.assertFalse(out.exists())
                        continue
                    self.assertEqual(p.returncode, 0, p.stderr)
                    self.assertEqual(json.loads(out.read_bytes())["merged"], expected)
                    if binary == RUST:
                        # Preserve a literal quoted << key when emitting YAML.
                        saved, restored = root / "copy.yml", root / "restored.json"
                        self.assertEqual(convert(RUST, src, saved).returncode, 0)
                        self.assertEqual(convert(GO, saved, restored).returncode, 0)
                        self.assertEqual(json.loads(restored.read_bytes())["merged"], expected)

    def test_yaml_alias_keys(self):
        samples = [
            "name: &k Hello\n*k: world",
            "name: &ab_c-1 08\nx: {*ab_c-1: v, other: *ab_c-1}",
            "name: &k hello\nquoted: '*k: quoted'\nblock: |\n  *k: block\n"
            "word: before*k:after # *k: comment\nx: {*k: '*k: kept'}",
            "name: &k 示例\n*k: 1\nnested: {*k: 2}\n---\n*missing: no",
        ]
        for raw in samples:
            with self.subTest(raw=raw), tempfile.TemporaryDirectory() as folder:
                src = Path(folder) / "in.yml"
                src.write_text(raw + "\n")
                results = []
                for i, binary in enumerate((GO, RUST)):
                    dest = src.with_name(f"{i}.json")
                    subprocess.run([binary, "config", "conv", "-i", src, "-o", dest],
                                   capture_output=True, env=ENV, timeout=5, check=True)
                    results.append(dest.read_bytes())
                self.assertEqual(*results)

    def test_yaml_alias_reuse(self):
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "test.yaml"
            for count in (99, 100, 250):
                src.write_text("plugins:\n - type: sequence\n   tag: main\n"
                               "   args:\n   - exec: &ok accept\n" + "   - exec: *ok\n" * count)
                for binary in (GO, RUST):
                    with self.subTest(binary=binary, count=count):
                        p = subprocess.run([binary, "config", "check", "-c", src],
                                           capture_output=True, env=ENV, timeout=4)
                        self.assertEqual(p.returncode, 0, p.stderr)

    def test_yaml_merge_runtime(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "shared.yaml"
            source.write_text("""plugins:
  - &base
    <<: {tag: !!binary /w==}
    type: hosts
    tag: base
    args: &args
      entries: ["a.test 192.0.2.1", "b.test 192.0.2.3"]
  - <<: *base
    tag: inherited
  - tag: active
    <<: *base
    args:
      <<: *args
      entries: ["a.test 192.0.2.2"]
  - type: sequence
    tag: main
    args:
      - exec: $active
      - matches: "!has_resp"
        exec: $inherited
""")
            for binary in (GO, RUST):
                with self.subTest(binary=binary):
                    p = subprocess.run([binary, "config", "check", "-c", source],
                                       capture_output=True, env=ENV, timeout=4)
                    self.assertEqual(p.returncode, 0, p.stderr)
                    result = resolve(binary, [], [("a.test", 1), ("b.test", 1)], settings=dict(include=[str(source)]))
                    self.assertEqual(result[0][-1][-1], socket.inet_aton("192.0.2.2"))
                    self.assertEqual(result[1][-1][-1], socket.inet_aton("192.0.2.3"))

    def test_config_filename_reading(self):
        cases = [
            (".toml", 'log = {level = "info"}', True),
            (".json", '{"log":{"level":"info"}}', True),
            (".json", 'log: {level: info}', False),
            (".env", "log.level=info", True),
            (".dotenv", "log.level=info", True),
            (".yaml", "log: {level: info}", True),
            (".yml", "log: {level: info}", True),
            (".config.toml", 'log = {level = "info"}', True),
            ("multi.name.json", '{"log":{"level":"info"}}', True),
            ("source.JSON", '{"log":{"level":"info"}}', False),
            ("source.TOML", 'log = {level = "info"}', False),
            ("source.Env", "log.level=info", False),
        ]
        for name in ("template", "test.", "test.conf", "test.ini", "test.props", "test.properties",
                     "test.prop", "test.hcl", "test.tfvars", "test.YAML", "test.YmL"):
            cases.append((name, "log: {level: info}", False))
        for name, raw, ok in cases:
            for binary in (GO, RUST):
                with self.subTest(name=name, binary=binary, raw=raw), tempfile.TemporaryDirectory() as folder:
                    root = Path(folder) / "dir.with.dots"
                    root.mkdir()
                    src = root / name
                    src.write_text(raw + "\n")
                    out = root / "converted.json"
                    for cmd in (["check", "-c", src], ["conv", "-i", src, "-o", out]):
                        p = subprocess.run([binary, "config", *cmd], env=ENV, timeout=5, capture_output=True)
                        self.assertEqual(p.returncode == 0, ok, (cmd, p.stderr))
                    if ok:
                        self.assertEqual(json.loads(out.read_bytes()), {"log": {"level": "info"}})
                        if binary == RUST and name in (".env", ".dotenv"):
                            self.assertFalse(out.stat().st_mode & 0o077)
                    else:
                        self.assertFalse(out.exists())

    def test_config_template_bytes(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            reference = None
            for name in ("default.yaml", "default.yml", "default.toml", "default.json",
                         "default.env", "default.dotenv", "template", ".toml", ".env"):
                with self.subTest(name=name):
                    templates = []
                    for i, binary in enumerate((GO, RUST)):
                        src = root / name
                        src.write_bytes(b"previous template\n" * 100)
                        subprocess.run([binary, "config", "gen", src], env=ENV,
                                       check=True, capture_output=True, timeout=5)
                        templates.append(src.read_bytes())
                        if src.suffix in (".yaml", ".yml", ".toml", ".json"):
                            out = root / f"output-{name}-{i}.json"
                            subprocess.run([binary, "config", "conv", "-i", src, "-o", out],
                                           env=ENV, check=True, capture_output=True, timeout=5)
                            if reference is None:
                                reference = json.loads(out.read_bytes())
                            self.assertEqual(json.loads(out.read_bytes()), reference)
                    self.assertEqual(*templates)

    def test_config_filename_writing(self):
        for name, gen, conv in [
            ("template", True, False), (".env", True, False), (".dotenv", True, False),
            (".json", True, False), (".toml", True, False), (".foo.yaml", True, True),
            ("template.", False, False), ("test.ENV", False, False),
            ("test.Yaml", False, False), ("test.JSON", False, False),
            ("test.conf", False, False), ("test.hcl", False, False),
        ]:
            for binary in (GO, RUST):
                with self.subTest(binary=binary, name=name), tempfile.TemporaryDirectory() as folder:
                    root = Path(folder)
                    out = root / name
                    p = subprocess.run([binary, "config", "gen", out], env=ENV, capture_output=True, timeout=5)
                    self.assertEqual(p.returncode == 0, gen, p.stderr)
                    if gen:
                        self.assertTrue(out.read_bytes().startswith(b"log:\n"))
                    elif name == "test.hcl":
                        self.assertEqual(out.read_bytes(), b"")
                    else:
                        self.assertFalse(out.exists())
                    for src in ("input.yaml", "input.env"):
                        dest = root / src
                        dest.mkdir()
                        source = dest / src
                        source.write_text("log.level=info\n" if src.endswith(".env") else "log: {level: info}\n")
                        p = subprocess.run([binary, "config", "conv", "-i", source, "-o", dest / name],
                                           env=ENV, capture_output=True, timeout=5)
                        self.assertEqual(p.returncode == 0, conv, p.stderr)
                        if name == "test.hcl":
                            self.assertEqual((dest / name).read_bytes(), b"")
                        elif not conv:
                            self.assertFalse((dest / name).exists())

    def test_config_failed_output(self):
        missing = ("properties", "prop", "props", "hcl", "tfvars", "ini")
        for binary in (GO, RUST):
            for ext in (*missing, "json", "toml"):
                with self.subTest(binary=binary, ext=ext), tempfile.TemporaryDirectory() as d:
                    root = Path(d)
                    out = root / f"out.{ext}"
                    src = root / "in.yaml"
                    cmd = [binary, "config", "conv", "-i", src, "-o", out]

                    def reject(args):
                        p = subprocess.run(args, env=ENV, capture_output=True, timeout=5)
                        self.assertEqual(p.returncode, 1, p.stderr)

                    src.write_text("broken: [\n")
                    reject(cmd)
                    self.assertFalse(out.exists())
                    raw = {"json": "x: .nan", "toml": "x: [null]"}.get(ext, "x: 1")
                    src.write_text(raw)
                    reject(cmd)
                    self.assertEqual(out.read_bytes(), b"")
                    self.assertEqual(src.read_text(), raw)
                    src.write_text("x: 1\n")
                    reject(cmd)
                    self.assertEqual(out.read_bytes(), b"")
                    out.write_bytes(b"existing")
                    src.write_text(raw)
                    reject(cmd)
                    self.assertEqual(out.read_bytes(), b"existing")
                    if ext in missing:
                        out.unlink()
                        gen = [binary, "config", "gen", out]
                        reject(gen)
                        self.assertEqual(out.read_bytes(), b"")
                        out.write_bytes(b"existing")
                        reject(gen)
                        self.assertEqual(out.read_bytes(), b"existing" if binary == RUST else b"")
                        out.unlink()
                        src.write_text("x: !!binary invalid!\n")
                        reject(cmd)
                        self.assertFalse(out.exists())
                        src.write_text("x: !!binary /w==\n")
                        reject(cmd)
                        self.assertEqual(out.read_bytes(), b"")
                        env = root / "in.env"
                        for data in (b"x=1\n", b"x=\xff\n"):
                            out.unlink()
                            env.write_bytes(data)
                            reject([binary, "config", "conv", "-i", env, "-o", out])
                            self.assertEqual(out.read_bytes(), b"")
                            self.assertEqual(env.read_bytes(), data)
                            if binary == RUST:
                                self.assertFalse(out.stat().st_mode & 0o077)

    def test_config_empty_settings(self):
        # Viper builds settings from non-null leaves. Lists are leaves,
        # so mapstructure still sees every field inside a plugin list.
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "entry.yaml"
            cases = [
                ({"log.level": {}, "log": {"level": "warn"}}, False),
                ({"log": {"level": "warn"}, "log.level": {"x": None}}, False),
                ({"log.level": "warn", "log": {"level": {}}}, True),
                ({"log": {"level": {"x": None}}, "log.level": "warn"}, True),
                ({"log": None, "log.level": "warn"}, True),
                ({"log.level": None, "log": {"level": "invalid"}}, False),
                ({"log": {"level": None}, "log.level": {}}, False),
                ({"include": {"x": {}}}, True),
                ({"include": {"x": None}}, True),
                ({"include": {"x": "child.yaml"}}, False),
                ({"plugins": ""}, True),
                ({"plugins": " "}, False),
                ({"plugins": [{"type": "hosts", "unused": None}]}, False),
                ({"plugins": [{"type": "hosts", "args": {"unused": {}}}]}, False),
                ({"plugins": {"type": "hosts", "unused": None}}, True),
                ({"api.status": {}, "log.sampling.enabled": {}}, True),
                ({"log": {"level": {"x": None}, "sampling": {"unused": {}}}}, True),
                ({"log": {"level": "invalid", "unused": {}}}, False),
            ]
            for key in ("unused", "api.unused", "log.sampling.unused"):
                for value in (None, {}, {"x": None, "y": {"z": {}}}, [], [None], "", 0, False):
                    cases.append(({key: value}, value is None or isinstance(value, dict)))
            for config, ok in cases:
                path.write_text(json.dumps(config))
                for binary in (GO, RUST):
                    with self.subTest(binary=binary, config=config):
                        p = subprocess.run([binary, "config", "check", "-c", path],
                                           cwd=folder, capture_output=True, env=ENV, timeout=4)
                        self.assertEqual(p.returncode == 0, ok, p.stderr)
        for binary in (GO, RUST):
            result = resolve(binary, [sequence("main", "black_hole 192.0.2.9")], [("a.test", 1)],
                             settings={"unused": {"a": None, "b": {}}, "log.level": {}})
            self.assertEqual(result[0][-1][-1], socket.inet_aton("192.0.2.9"))

    def test_config_dotted_map_over_leaf(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            src, inc = root / "entry.json", root / "include.yaml"
            inc.write_text("include: [entry.json]\n")
            for value in ("bad", False, 3, [], ["entry"]):
                for name, mapping, ok in (
                    ("sampling", {}, True), ("sampling", {"initial": 3}, True),
                    ("sampling", {"unknown": None}, False), ("sampling", {"enabled": "bad"}, False),
                    ("buffer", {"enabled": False}, True), ("rotation", {"max_size": 1}, True),
                    ("level", {}, False), ("args", {"duration": 1}, True),
                    ("args", {"duration": "bad"}, False),
                ):
                    nested = {name: value}
                    if name == "args":
                        nested["type"] = "sleep"
                    parent = "plugins" if name == "args" else "log"
                    config = {parent: nested, parent.upper() + "." + name: mapping}
                    for data in (config, dict(reversed(config.items()))):
                        src.write_text(json.dumps(data))
                        for path in (src, inc):
                            for binary in (GO, RUST):
                                with self.subTest(binary=binary, config=data, path=path):
                                    p = subprocess.run([binary, "config", "check", "-c", path],
                                                       cwd=root, capture_output=True, env=ENV, timeout=5)
                                    self.assertEqual(p.returncode == 0, ok, p.stderr)
            for binary in (GO, RUST):
                answer = resolve(binary, [sequence("main", "black_hole 192.0.2.71")],
                                 [("sampling.test", 1)], log=root / f"sampling-{binary == RUST}.log",
                                 log_options={"sampling": False},
                                 settings={"log.sampling": {"enabled": True, "initial": 5}})
                self.assertEqual(answer[0][-1][1], socket.inet_aton("192.0.2.71"))

    def test_config_selected_literal_fields(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            src, inc = root / "entry.json", root / "include.yaml"
            inc.write_text("include: [entry.json]\n")
            for field, ok in (({"health_check.enabled": True}, False),
                              ({"health_check": {"enabled": True}}, True)):
                args = {"upstreams": [{"addr": "127.0.0.1:53"}], **field}
                for flat, nested in ((args, False), (args, []), (args, None), (None, args)):
                    doc = {"plugins": {"type": "forward", "args": nested}, "plugins.args": flat}
                    for data in (doc, dict(reversed(doc.items()))):
                        src.write_text(json.dumps(data))
                        for path in (src, inc):
                            for binary in (GO, RUST):
                                with self.subTest(binary=binary, config=data, path=path):
                                    p = subprocess.run([binary, "config", "check", "-c", path],
                                                       cwd=root, capture_output=True, env=ENV, timeout=5)
                                    self.assertEqual(p.returncode == 0, ok, p.stderr)

    def test_config_dotted_null_mappings(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "entry.yml"
            for key, valid in (("sampling", {"initial": 1}), ("rotation", {"max_size": 1}),
                               ("buffer", {"size": 1024}), ("level", {})):
                for mapping, ok in ((valid, key != "level"), ({}, key != "level"),
                                    ({"enabled": None}, key != "level"), ({"unknown": None}, False),
                                    ({"unknown": {}}, False), ({"enabled": {}}, False)):
                    for direct, nested in ((mapping, None), (None, mapping)):
                        config = {"log." + key: direct, "log": {key: nested}}
                        for order in (config, dict(reversed(config.items()))):
                            path.write_text(json.dumps(order))
                            for binary in (GO, RUST):
                                with self.subTest(binary=binary, config=order):
                                    p = subprocess.run([binary, "config", "check", "-c", path],
                                                       cwd=folder, capture_output=True, env=ENV, timeout=4)
                                    self.assertEqual(p.returncode == 0, ok, p.stderr)

    def test_config_nested_null_mappings(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "entry.json"
            def check(config, ok):
                path.write_text(json.dumps(config))
                for binary in (GO, RUST):
                    with self.subTest(binary=binary, config=config):
                        p = subprocess.run([binary, "config", "check", "-c", path],
                                           cwd=folder, capture_output=True, env=ENV, timeout=4)
                        self.assertEqual(p.returncode == 0, ok, p.stderr)
            for enabled in ("true", "false", "invalid", False, 1, None):
                args = dict(upstreams=[dict(addr="127.0.0.1:53")], health_check=dict(enabled=enabled))
                check({"plugins": dict(type="forward", args=args), "plugins.args": None,
                       "plugins.args.health_check": None}, enabled != "invalid")
            for name in ("unknown", "unknown.sub"):
                for value in (None, {}, {"x": None}):
                    check({"log": {"sampling": {"initial": 1}}, "log.sampling": None,
                           "log.sampling." + name: value}, True)
            path.write_text(json.dumps({"log": {"sampling": {"initial": 1}}, "log.sampling": None,
                                        "log.sampling.unknown..sub": None}))
            self.assertNotEqual(subprocess.run([RUST, "config", "check", "-c", path],
                                               cwd=folder, capture_output=True, env=ENV, timeout=4).returncode, 0)

    def test_config_empty_log_defaults(self):
        with tempfile.TemporaryDirectory() as folder, socket.socket(type=socket.SOCK_DGRAM) as up:
            up.bind(("127.0.0.1", 0))
            plugins = [
                dict(type="forward", tag="resolver", args=dict(timeout_ms=25, upstreams=[
                    dict(addr="127.0.0.1:%d" % up.getsockname()[1], tag="primary")])),
                sequence("main", "$resolver"),
            ]
            cases = [
                {"production": {}}, {"production": None}, {"production": {"x": None}},
                {"sampling": {"initial": 1, "enabled": {}}},
                {"sampling": {"initial": 1, "enabled": None}},
                {"sampling": {"initial": 1}}, {"sampling": {"enabled": {}}},
                {"sampling.enabled": {}, "sampling.initial": 1},
                {"sampling": {"initial": 1, "enabled": False}},
            ]
            variants = [(opts, {}) for opts in cases]
            variants += [({"sampling": {"initial": 1}},
                          {"log.sampling": None, "LOG.Sampling.Enabled": value})
                         for value in ({}, None, {"x": None})]
            for i, (options, settings) in enumerate(variants):
                def run(binary):
                    log = Path(folder) / f"{i}-{binary == RUST}.log"
                    resolve(binary, plugins, [("timeout.test", 1)] * 3, log=log,
                            log_options=options, settings=settings)
                    lines = log.read_text().splitlines()
                    return "\t" in lines[0], sum("uqid" in line for line in lines)
                with self.subTest(options=options, settings=settings):
                    self.assertEqual(run(GO), run(RUST))

    def test_config_default_include(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "sub").mkdir()
            entry = root / "sub" / "entry.yml"
            (root / "empty.yml").write_text("plugins: []")
            def check(value, ok):
                entry.write_text(json.dumps({"include": value}))
                for binary in (GO, RUST):
                    with self.subTest(value=value, binary=binary, expected=ok):
                        result = subprocess.run([binary, "config", "check", "-c", entry],
                                                cwd=root, env=ENV, timeout=4, capture_output=True)
                        self.assertEqual(result.returncode == 0, ok, result.stderr)

            for value in ("", [], {}, None):
                check(value, True)
            for value in ([""], [None], ",empty.yml"):
                check(value, False)
            # Default discovery uses the working directory, including from
            # nested files. Require the selected file to provide a plugin.
            (root / "config.yaml").write_text("plugins: [{tag: item, type: hosts}]")
            (root / "sub" / "config.yaml").write_text("plugins: [")
            (root / "use.yml").write_text("plugins: [{type: sequence, args: [{exec: '$item'}]}]")
            for value in (["", "use.yml"], [None, "use.yml"], ",use.yml", "empty.yml,,use.yml",
                          "empty.yml,", ["empty.yml", None]):
                check(value, True)
            for value in (["", ""], "empty.yml,,", [" "], [[""]], [{}], ["empty.yml,use.yml"]):
                check(value, False)
            (root / "config.json").write_text("{")
            check([""], False)
            (root / "config.json").write_text('{"include":[""]}')
            check([None], False)
            (root / "config.json").unlink()
            (root / "config.yaml").unlink()
            (root / "config.env").write_text("include=$MOSDNS_TEST_INCLUDE\n")
            entry.write_text("include: ['']")
            sentinel = "test-only-missing-file.yaml"
            result = subprocess.run([RUST, "config", "check", "-c", entry], cwd=root,
                                    env=dict(ENV, MOSDNS_TEST_INCLUDE=sentinel), timeout=4, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"dotenv", result.stderr)
            self.assertNotIn(sentinel.encode(), result.stdout + result.stderr)

    def test_config_discovery_order(self):
        for ext in ("properties", "props", "prop", "hcl", "tfvars", "ini", "conf", "YAML"):
            for binary in (GO, RUST):
                with self.subTest(binary=binary, ext=ext), tempfile.TemporaryDirectory() as folder:
                    root = Path(folder)
                    (root / ("config." + ext)).write_text("log: {level: warn}\n")
                    (root / "config.env").write_text("log.level=info\n")
                    for valid in (False, True):
                        if valid:
                            (root / "config.yaml").write_text("log: {level: debug}\n")
                        p = subprocess.run([binary, "config", "check"], cwd=root, env=ENV, timeout=5,
                                           capture_output=True)
                        self.assertEqual(p.returncode == 0, valid or ext in ("ini", "conf", "YAML"), p.stderr)
                    (root / "config.yaml").write_text("include: [config." + ext + "]\n")
                    p = subprocess.run([binary, "config", "check"], cwd=root, env=ENV, timeout=5,
                                       capture_output=True)
                    self.assertNotEqual(p.returncode, 0)

    def test_config_formats_and_includes(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            def run(binary, *args, ok=True):
                p = subprocess.run([binary, "config", *args], env=ENV, cwd=root,
                                   capture_output=True, timeout=5)
                self.assertEqual(p.returncode == 0, ok, (args, p.stdout, p.stderr))
            for binary in (GO, RUST):
                run(binary, "gen", "template")
                run(binary, "check", "-c", "template", ok=False)
                (root / "template").replace(root / "template.yaml")
                run(binary, "check", "-c", "template.yaml")
            for ext in ("yaml", "toml", "json", "yml"):
                for i, binary in enumerate((GO, RUST)):
                    path = f"template{i}.{ext}"
                    run(binary, "gen", path)
                    run(RUST, "check", "--config=" + path)
                    run(GO, "check", "-c", path)
            run(RUST, "conv", "-i", "template0.yaml", "-o", "new.toml")
            run(RUST, "conv", "--in=new.toml", "--out", "new.json")
            run(RUST, "conv", "-i", "new.json", "-o", "new.yml")
            run(GO, "check", "-c", "new.yml")
            before = (root / "new.json").read_bytes()
            run(RUST, "conv", "-i", "new.toml", "-o", "new.json", ok=False)
            self.assertEqual((root / "new.json").read_bytes(), before)
            # Paths start at the working directory, even inside subdirectories.
            (root / "sub").mkdir()
            (root / "sub/rules.toml").write_text('include = ["data.json"]\n')
            (root / "data.json").write_text(json.dumps(dict(plugins=[
                dict(tag="store", type="cache"),
                sequence("main", "$store", "black_hole 192.0.2.2")])))
            with socket.socket(type=socket.SOCK_DGRAM) as probe:
                probe.bind(("127.0.0.1", 0))
                addr = probe.getsockname()
            (root / "config.yml").write_text(json.dumps(dict(
                include=["sub/rules.toml"], plugins=[
                    dict(type="udp_server", args=dict(entry="main", listen=f"127.0.0.1:{addr[1]}"))])))
            for binary in (GO, RUST):
                run(binary, "check")
                run(binary, "check", "-c", "data.json")
            proc = subprocess.Popen([RUST, "start", "--as-service", "-d", root.name, "--cpu=2"],
                                    cwd=root.parent, stderr=subprocess.PIPE, env=ENV)
            try:
                self.assertTrue(select.select([proc.stderr], [], [], 5)[0])
                self.assertIn(b"native UDP, 2 workers", proc.stderr.readline())
                with socket.socket(type=socket.SOCK_DGRAM) as s:
                    s.settimeout(2)
                    s.sendto(bytes.fromhex("01000100000100000000000001610000010001"), addr)
                    self.assertEqual(s.recv(2048)[-4:], socket.inet_aton("192.0.2.2"))
            finally:
                proc.terminate()
                proc.wait(timeout=3)
                proc.stderr.close()
            self.assertEqual(proc.returncode, 0)
            (root / "extras.yaml").write_text("plugins: []\n")
            (root / "scalar.yml").write_text("include: data.json,extras.yaml\n")
            for binary in (GO, RUST):
                run(binary, "check", "-c", "scalar.yml")
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]
            (root / "api.yaml").write_text(f'include: data.json\napi: {{http: "127.0.0.1:{port}", status: false}}\n')
            proc = subprocess.Popen([RUST, "start", "-d", root.name, "-c", "api.yaml", "--cpu=-1"],
                                    cwd=root.parent, stderr=subprocess.PIPE, env=ENV)
            try:
                self.assertTrue(select.select([proc.stderr], [], [], 5)[0])
                self.assertIn(b"native API", proc.stderr.readline())
                conn = HTTPConnection("127.0.0.1", port, timeout=2)
                try:
                    conn.request("GET", "/plugins/store/dump")
                    self.assertEqual(conn.getresponse().read()[:2], b"\x1f\x8b")
                finally:
                    conn.close()
            finally:
                proc.terminate()
                proc.wait(timeout=3)
                proc.stderr.close()
            for depth in [8, 9]:
                for i in range(depth):
                    (root / f"{i}.yml").write_text(f"include: [{i+1}.yml]\n")
                (root / f"{depth}.yml").write_text("plugins: []\n")
                for binary in (GO, RUST):
                    run(binary, "check", "-c", "0.yml", ok=depth == 8)
            (root / "loop.yml").write_text("include: [loop.yml]\n")
            run(RUST, "check", "-c", "loop.yml", ok=False)
            (root / "duplicate.yml").write_text("include: [data.json, data.json]\n")
            run(RUST, "check", "-c", "duplicate.yml", ok=False)

    def test_redirect_chain(self):
        plugins = [
            dict(type="redirect",tag="redirect1",args=dict(rules=["domain:test alias.local"])),
            dict(type="redirect",tag="redirect2",args=dict(rules=["alias.local dest.local"])),
            sequence("child", "$redirect1", "$redirect2",
                     dict(matches="qname full:dest.local",exec="black_hole 192.0.2.10 2001:db8::1")),
            sequence("main","cache 1024",dict(matches="has_resp",exec="accept"), "$child",
                     dict(matches=["qname full:source.test","cname full:dest.local"],exec="ttl 120"),
                     dict(matches="!has_resp",exec="reject 3")),
        ]
        records = self.compare(plugins,[("Source.test",1),("Source.test",1),
                                        ("Source.test",28),("unknown.net",1)])
        self.assertEqual([r[2] for r in records],[3,3,3,0])
        self.assertEqual(records[0][-1][0][2],120)
        self.assertEqual(records[-1][0]&15,3)

    def test_redirect_decimal_escape(self):
        rule = dict(type="redirect", tag="rewrite", args=dict(rules=[r"source.test d\101st.local"]))
        child = sequence("child","$rewrite",dict(matches="qname full:dest.local",exec="reject 5"),
                         "black_hole 192.0.2.1")
        results = self.compare([rule,child,sequence("main","$child",
            dict(matches="cname full:dest.local",exec="reject 5"))], [("source.test",1)])
        self.assertEqual(results[0][2],2)

    @unittest.skipUnless(sys.maxsize > 2**32, "requires 64-bit durations in seconds")
    def test_wide_cache_seconds(self):
        # The mapping lifetime and lazy retention wrap as signed nanoseconds.
        # The TTL in the answer is capped in seconds, before that conversion.
        for seconds, kept in [(1 << 32, True), (9_223_372_037, False),
                              (18_446_744_104, True), (2**63 - 1, False), (-1, True)]:
            for binary in (GO, RUST):
                with self.subTest(binary=binary, seconds=seconds):
                    plugins = [
                        dict(type="reverse_lookup", tag="names",
                             args=dict(ttl=seconds, handle_ptr=True)),
                        dict(type="cache", tag="store",
                             args=dict(lazy_cache_ttl=seconds, dump_interval=seconds)),
                        sequence("main", "$names", "$store", dict(matches="has_resp", exec="accept"),
                                 "black_hole 192.0.2.1", dict(matches="!has_resp", exec="reject 3")),
                    ]
                    def metrics(port):
                        api = HTTPConnection("127.0.0.1", port, timeout=2)
                        try:
                            api.request("GET", "/metrics")
                            response = api.getresponse()
                            self.assertEqual(response.status, 200)
                            lines = response.read().decode().splitlines()
                            self.assertIn('mosdns_cache_hit_total{tag="store"} %d' % kept, lines)
                        finally:
                            api.close()
                    first, second, ptr = resolve(binary, plugins, [
                        ("wide.test", 1), ("wide.test", 1), ("1.2.0.192.in-addr.arpa", 12)],
                        after=metrics)
                    self.assertEqual(first[-1][0][2], 300)
                    self.assertEqual(second[-1][1], first[-1][1])
                    self.assertEqual(ptr[0] & 15, 0 if kept else 3)
                    self.assertEqual(ptr[2], int(kept))

    def test_reverse_api_inputs(self):
        from urllib.parse import quote_from_bytes
        inputs = [
            "192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::1%eth0", "fe80::%lo",
            "::ffff:192.0.2.1", "::ffff:c000:201", "0:0:0:0:0:ffff:192.0.2.1", "::", "1::",
            "invalid", "%test", "192.0.2", "1.2.3.4.5", "1.2.3.4.", ".1.2.3.4",
            "1..2.3", "1.2.3.", "1.2.03.4", "1.2.3.256", "1.2.3.-1", "1.2.3.4%eth0",
            "bad.example", "1:2:3", ":", ":::", "::%", "1::2::3", "::::", "2001:db8::zz",
            "1:2:3:4:5:6:7:8:9", "12:ff:", "1:2:3:4:5:6:7:8::", "2:3:4:5:6:7:8::9",
            "1:23456::", "1:2:3.", "::ffff:256.0.2.1", "1::2:3:4:5:6:7:192.0.2.1",
            "1:2:3:4:5:6:7:8!", "1:2:3:4:5:6:7:8:1.2.3.4", "::ffff:1.2.3%zone",
            "2001:db8::1%", "abc:12?", "[2001:db8::1]", "中文", "空 格", "a\\b", '"hi"',
            "\t\n\r\a\b\v\f\0\x7f", "\u00a0\u200b", "a\u0301", "😀",
        ]
        queries = ["", "ip", "ip=", "ip&ip=192.0.2.1", "ip=%zz", "ip=1+2.0.2.1",
                   "ip=1%2B2.0.2.1", "ip=%c0%80%e2%82", "ip=::ffff:192.0.2.1%25eth1",
                   "%69p=192.0.2.1", "ip=ignored;bad&ip=192.0.2.1", "ip=%ff",
                   "ip=2001:db8::1%25%ff", "ip=%ff.%ff", "ip=192.0.2.1&ip=bad",
                   "ip=192.0.2.1" + "&"*9999, "ip=192.0.2.1" + "&"*10000]
        queries += ["ip="+quote_from_bytes(x.encode()) for x in inputs]
        plugins = [dict(type="reverse_lookup", tag="names"),
                   sequence("main", "$names", "black_hole 192.0.2.1 2001:db8::1")]
        def run(binary):
            rows = []
            def check(port):
                for q in queries:
                    c = HTTPConnection("127.0.0.1", port, timeout=3)
                    try:
                        c.request("GET", "/plugins/names/?" + q)
                        r = c.getresponse()
                        rows.append((r.status, r.getheader("Content-Type"),
                                     r.getheader("X-Content-Type-Options"), r.read()))
                    finally:
                        c.close()
            resolve(binary, plugins, [("MiXeD.test",1), ("MiXeD.test",28)], after=check)
            return rows
        go, rust = run(GO), run(RUST)
        for q, expected, actual in zip(queries, go, rust, strict=True):
            with self.subTest(query=q[:60], length=len(q)):
                self.assertEqual(actual, expected)

    def test_reverse_lookup(self):
        for binary in (GO, RUST):
            for handle in (True, False):
                plugins = [
                    dict(type="reverse_lookup", tag="names",
                         args=dict(ttl=30, size=1024, handle_ptr=handle)),
                    sequence("main", "$names", "black_hole 192.0.2.1 2001:db8::1",
                             dict(matches="!has_resp",exec="reject 3")),
                ]
                def api(port):
                    for value, status, want in [
                            ("192.0.2.1", 200, b"MiXeD.test."),
                            ("2001%3Adb8%3A%3A1", 200, b"MiXeD.test."),
                            ("2001%3Adb8%3A%3A1%25eth0", 200, b"MiXeD.test."),
                            ("2001%3Adb8%3A%3A1%eth0", 400, None),
                            ("%bad%&ip=192.0.2.1", 200, b"MiXeD.test."),
                            ("192.0.2.2", 200, b""),
                            ("192.0.2.999", 400, None), ("", 400, None)]:
                        conn = HTTPConnection("127.0.0.1", port, timeout=2)
                        try:
                            conn.request("GET", "/plugins/names/?ip=" + value)
                            response = conn.getresponse()
                            body = response.read()
                            self.assertEqual(response.status, status, (binary, body))
                            if want is not None:
                                self.assertEqual(body, want, binary)
                        finally:
                            conn.close()
                    conn = HTTPConnection("127.0.0.1", port, timeout=2)
                    try:
                        conn.request("GET", "/plugins/names/?ip&ip=192.0.2.1")
                        self.assertEqual(conn.getresponse().status, 400)
                    finally:
                        conn.close()
                queries = [("MiXeD.test",1), ("MiXeD.test",28),
                           ("1.2.0.192.in-addr.arpa",12),
                           (ipaddress.ip_address("2001:db8::1").reverse_pointer,12)]
                answers = resolve(binary, plugins, queries, after=api)
                for ans in answers[:2]:
                    self.assertEqual(ans[-1][0][2], 30)
                for ans in answers[2:]:
                    if handle:
                        self.assertEqual(ans[-1], ((12,1,5,12),b"\x05MiXeD\x04test\x00"), binary)
                    else:
                        self.assertEqual(ans[0]&15,3)

    def test_binding_alpn_escapes(self):
        # The master file and the ALPN list each have an escaping layer.
        # Check the actual packed protocols as well as debug_print text.
        for value in [r'"foo\\,bar,h2"', r'"foo\\\044bar,h2"', r'"foo\092\044bar,h2"',
                      r'"foo\\\\bar,h2"', r'"foo\092\092bar,h2"', r'h2\\,x,h3',
                      r'"h2\,h3"', r'"h2\044h3"', r'"a\255b"', r'"a\000b"',
                      r'"a\"b,c\;d"', r'"a\032b"', '""', 'h2,h3', 'x'*255, '"测试"', r'"a\999b"', r'"foo\.bar"']:
            with self.subTest(value=value):
                param = 'mandatory=alpn,port alpn=' + value + ' port=8443 key65400="end"'
                self.compare_zone_samples({64: "SVCB 1 @ " + param, 65: "HTTPS 2 MiXeD.site. " + param})

    def test_binding_invalid_alpn_lists(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "test.yaml"
            for value in [r'"h2\,"', r'"h2\\q"', r'"h2\092"', r'"h2,,h3"', ',h3', 'h2,',
                          '"h2"port=443', 'h"2"', '"h2""h3"']:
                for kind in ("SVCB", "HTTPS"):
                    with self.subTest(kind=kind, value=value):
                        rule = f'test. IN {kind} 1 . alpn={value}'
                        config = dict(plugins=[dict(type="arbitrary", tag="zone", args=dict(rules=[rule]))])
                        path.write_text(json.dumps(config))
                        for binary in (GO, RUST):
                            result = subprocess.run([binary, "config", "check", "-c", path],
                                                    env=ENV, capture_output=True, timeout=5)
                            self.assertNotEqual(result.returncode, 0, (binary, result.stdout))

    def test_binding_parameter_order(self):
        # Go writes sorted wire keys but prints the zone's original order.
        for params in ['port=443 alpn="h2,h3"', 'mandatory=port,alpn alpn=h2 port=8443',
                       'mandatory=port,alpn ipv4hint=192.0.2.3 port=443 alpn=h2',
                       'key65400="hi there;d" alpn=h3 port=443',
                       'alpn=h3 ech=AAECAw== no-default-alpn',
                       r'port=443 alpn="foo\\,bar,h2" mandatory="port,alpn"',
                       'ohttp dohpath="/dns-query{?dns}" alpn=h2',
                       'key65000=hi mandatory=key65000,port,alpn alpn=h2 port=53']:
            with self.subTest(params=params):
                self.compare_zone_samples({64: "SVCB 1 @ " + params, 65: "HTTPS 2 MiXeD.site. " + params})

    def test_binding_order_after_redirect(self):
        records = [
            "target.test. 300 IN {kind} 1 . alpn=h3 port=443",
            'target.test. 300 IN {kind} 2 . port=8443 alpn=h2 mandatory="port,alpn"',
            "target.test. 300 IN {kind} 3 . key65400=hi alpn=h2",
        ]
        rules = [line.format(kind=kind) for kind in ("SVCB", "HTTPS") for line in records]
        logs = self.compare_zone_redirect(rules, (64, 65))
        for log in logs:
            self.assertIn('2 . port="8443" alpn="h2" mandatory="port,alpn"', log)
            self.assertIn('3 . key65400="hi" alpn="h2"', log)

    def test_zone_hex_case(self):
        for digit in range(8):
            text = "a" * digit + "B" + "c" * (7 - digit)
            with self.subTest(digit=digit):
                self.compare_zone_samples({52: "tLsA 3 1 1 " + text * 8, 53: "SMIMEA 3 1 1 " + text * 8,
                                           63: "ZONEMD 10 1 1 " + text * 12})
        self.compare_zone_samples({52: "TLSA 3 1 1 ( aBCd ; comment\n " + "ef01" * 15 + " )",
                                   53: "SMIMEA 3 1 1 ( 1234\n 5A6b )",
                                   63: "ZoneMD 10 1 1 ( " + "aBCd" * 23 + "\n 012F )"})

        # RFC 3597 describes wire bytes. Go renders these in lowercase.
        for names in (("TLSA", "SMIMEA", "ZONEMD"), ("TYPE52", "TYPE53", "TYPE63")):
            self.compare_zone_samples({52: names[0] + r" \# 35 030101" + "ABCD" * 16,
                                       53: names[1] + r" \# 35 030101" + "ABCD" * 16,
                                       63: names[2] + r" \# 54 0000000A0101" + "ABCD" * 24})

    def test_zone_hip_nsec3_case(self):
        for digit in range(8):
            hit = "a" * digit + "B" + "c" * (7 - digit)
            owner = "U" * digit + "v" + "T" * (7 - digit)
            with self.subTest(digit=digit):
                self.compare_zone_samples({55: f"HiP 2 {hit * 4} YWJj host.test.",
                                           50: f"nSec3 1 0 2 aBcD {owner * 4} A AAAA"})
        self.compare_zone_samples({55: r"HIP \# 9 02020003ABCD616263",
                                   50: r"NSEC3 \# 26 010000020014" + "FF" * 20})
        texts = ("ABCD", "BcDe", "cdef", "DEfa")
        rules = [f"target.test. 300 IN HIP 2 {text * 8} YWJj host.test." for text in texts]
        rules += [f"target.test. 300 IN NSEC3 1 0 2 aBcD {text * 8} A AAAA" for text in texts]
        logs = self.compare_zone_redirect(rules, (55, 50))
        for log in logs:
            for text in texts:
                self.assertIn(text * 8, log)

    def test_zone_hex_after_redirect(self):
        records = {52: "TLSA 3 1 1", 53: "SMIMEA 3 1 1", 63: "ZONEMD 10 1 1"}
        rules = [f"target.test. 300 IN {header} " + text * (24 if kind == 63 else 16)
                 for kind, header in records.items() for text in ("abcd", "BcDe", "cdef", "DEfa")]
        logs = self.compare_zone_redirect(rules, records)
        for log in logs:
            for text in ("abcd", "BcDe", "cdef", "DEfa"):
                self.assertIn(text * 16, log)

    def compare_zone_redirect(self, rules, kinds):
        zone = dict(type="arbitrary", tag="zone", args=dict(rules=rules))
        plugins = [
            zone,
            # Keep Go on one shard. At size 64 each shard holds only one key.
            dict(type="cache", tag="store", args=dict(size=32)),
            dict(type="redirect", tag="alias", args=dict(rules=["start.test target.test"])),
            sequence("chain", "$alias", "$zone"),
            sequence("main", "$store", dict(matches="has_resp", exec="debug_print hit"),
                     dict(matches="!has_resp", exec="$chain"), "debug_print packet"),
        ]
        def run(binary):
            with tempfile.TemporaryDirectory() as folder:
                log = Path(folder) / "order.log"
                resolve(binary, plugins, [("start.test",kind) for kind in kinds]*2, log=log)
                events = [json.loads(line) for line in log.read_text().splitlines()]
                self.assertEqual(sum("response" in v and v["msg"]=="hit" for v in events), len(kinds))
                return [v["response"] for v in events if "response" in v and v["msg"]=="packet"]
        expected, actual = run(GO),run(RUST)
        self.assertEqual(len(expected), 2 * len(kinds))
        for i, (a,b) in enumerate(zip(expected,actual,strict=True)):
            with self.subTest(index=i):
                self.assertIn("\tCNAME\t",a)
                self.assertEqual(a,b)
        return expected

    def test_amtrelay_discovery(self):
        for discovery in (0, 1):
            for family, target in enumerate([".", "192.0.2.1", "2001:db8::1", "gateway"]):
                with self.subTest(discovery=discovery, family=family):
                    self.compare_zone_samples({260: f"AMTRELAY 42 {discovery} {family} {target}"})
        for family, target in [(129, "192.0.2.1"), (130, "2001:db8::1"), (131, "@"),
                               (4, "."), (255, "unused")]:
            with self.subTest(family=family):
                self.compare_zone_samples({260: f"AMTRELAY 42 0 {family} {target}"})
        for form in ("AMTRELAY", "TYPE260"):
            for raw in ["", "2a", "2a01", "2a02", "2a03", "2a04", "2a81c0000201",
                        "2a820000", "2a83016100", "2a01c0000201ff", "2a03016100ff"]:
                with self.subTest(form=form, raw=raw):
                    self.compare_zone_samples({260: f"{form} \\# {len(raw)//2} {raw}"})
        rules = ["target.test. 300 IN AMTRELAY " + record for record in (
            "42 0 1 192.0.2.5", "43 1 1 192.0.2.1", "44 1 2 2001:db8::1",
            "45 1 3 MiXeD.example.", "46 0 3 end.example.")]
        for log in self.compare_zone_redirect(rules, [260]):
            self.assertIn("43 1 1 192.0.2.1", log)
            self.assertIn("45 1 3 MiXeD.example.", log)

    def test_arbitrary_record_inventory(self):
        # Choose owners with no common suffix with RDATA names. This makes the
        # payload independent of any owner-name compression in the DNS header.
        samples = json.loads((Path(__file__).parent / "testdata" / "zone.json").read_text())
        self.compare_zone_samples(samples)
        bitmap = "TYPE11 TYPE22 TYPE23 TYPE38 TYPE40 TYPE54 TYPE66 TYPE259 TYPE262"
        self.compare_zone_samples({
            30: f"NXT next. {bitmap}", 46: "RRSIG TYPE66 8 2 300 20300101000000 20200101000000 123 test. YWJj",
            47: f"NSEC next. {bitmap}", 50: f"NSEC3 1 0 2 abcd AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA {bitmap}",
            62: f"CSYNC 1 0 {bitmap}",
        })
        self.compare_zone_samples({
            "23": "NSAP-PTR @", "29": "LOC 5 30 10.501 S 11 0 0.001 E -50.51m .10m 123m 25.1m",
            "30": "NXT @ A AAAA", "55": "HIP 2 abcd YWJj first. last.", "57": "RKEY 0 2 1 YWJj",
            "260": "AMTRELAY 42 0 3 gateway",
        })
        self.compare_zone_samples({29: "LOC 40 N 7 W 5m", 45: "IPSECKEY 20 0 0 .", 260: "AMTRELAY 42 0 2 2001:db8::1"})
        self.compare_zone_samples({
            29: "LOC 0 N 0 E -0.10m 0.01m 0.10m 100m",
            45: "IPSECKEY 1 2 1 2001:db8::1 YWJj", 260: "AMTRELAY 3 0 0 .",
        })

        self.compare_zone_samples({
            2: "NS @", 3: "MD @", 4: "MF @", 5: "CNAME @", 6: "SOA @ @ 1 2 3 4 5",
            7: "MB @", 8: "MG @", 9: "MR @", 12: "PTR @", 14: "MINFO @ @", 15: "MX 10 @",
            16: 'TXT "@"', 17: "RP @ @", 24: "SIG A 8 2 300 20300101000000 20200101000000 123 @ YWJj",
            33: "SRV 1 2 53 @", 35: 'NAPTR 1 2 "s" "a b" "" @', 39: "DNAME @",
            45: "IPSECKEY 10 3 1 @ YWJj",
            46: "RRSIG A 8 2 300 20300101000000 20200101000000 123 @ YWJj",
            47: "NSEC @ A AAAA", 64: 'SVCB 1 @ alpn="h2"', 65: 'HTTPS 1 @ alpn="h2"',
            260: "AMTRELAY 0 0 1 ::ffff:192.0.2.1",
        })
        self.compare_zone_samples({
            24: r"SIG A 8 2 300 20300101000000 20200101000000 123 \@ YWJj",
            46: r"RRSIG A 8 2 300 20300101000000 20200101000000 123 \@ YWJj",
        })

    def compare_zone_samples(self, samples):
        rules = [f"$ORIGIN zone.test.\ninventory.example. 60 IN {body}" for body in samples.values()]
        plugins = [dict(type="arbitrary", tag="zone", args=dict(rules=rules)),
                   sequence("main", "$zone", "debug_print packet", dict(matches="!has_resp", exec="reject 3"))]
        def run(binary):
            results = {}
            def exchange(client, addr):
                for key in samples:
                    kind = int(key)
                    name = b"\x09inventory\x07example\0"
                    q = name + struct.pack("!HH", kind, 1)
                    client.sendto(struct.pack("!6H", kind, 256, 1, 0, 0, 0) + q, addr)
                    try:
                        reply = client.recv(4096)
                    except socket.timeout:
                        self.fail((binary, kind, "no DNS response"))
                    header = struct.pack("!6H", kind, 0x8180, 1, 1, 0, 0) + q
                    self.assertEqual(reply[:len(header)], header, (binary, kind))
                    rr = reply[len(header):]
                    owner = b"\xc0\x0c" if rr.startswith(b"\xc0\x0c") else name
                    self.assertTrue(rr.startswith(owner))
                    payload = rr[len(owner)+10:]
                    self.assertEqual(rr[len(owner):len(owner)+10], struct.pack("!HHIH", kind, 1, 60, len(payload)))
                    self.assertEqual(bool(payload), kind != 128, (binary, kind))
                    if kind in (6, 14):
                        # SOA and MINFO may compress the second name.
                        first, pos = self.read_wire_name(reply, len(reply)-len(payload))
                        second, pos = self.read_wire_name(reply, pos)
                        self.assertEqual(len(reply)-pos, 20 if kind == 6 else 0)
                        results[kind] = (first, second, reply[pos:])
                    else:
                        results[kind] = payload
            with tempfile.TemporaryDirectory() as folder:
                log = Path(folder) / "debug.log"
                resolve(binary, plugins, [], log=log, exchange=exchange)
                events = [json.loads(line) for line in log.read_text().splitlines()]
                packets = [v for v in events if v["msg"] == "packet"]
                self.assertEqual(len(packets), 2 * len(samples))
                return {kind: (results[kind], packets[2*i]["query"], packets[2*i+1]["response"])
                        for i, kind in enumerate(results)}
        expected, actual = run(GO), run(RUST)
        for kind in expected:
            with self.subTest(kind=kind):
                self.assertEqual(expected[kind], actual[kind])

    def test_arbitrary_extra_record_formats(self):
        records = [
            (18, "AFSDB 1 db"), (20, 'ISDN "1234 56"'), (21, "RT 2 router"), (26, "PX 5 x y"), (36, "KX 10 key"),
            (37, "CERT PKIX 100 ED25519 YWJj"), (42, "APL 1:192.0.2.0/24 !2:2001:db8::/32 1:0.0.0.0/0"),
            (49, "DHCID ( YWJj ZGVm )"), (53, "SMIMEA 3 1 1 0123abcd"), (56, 'NINFO "hi" "there"'),
            (58, "TALINK first last"), (62, "CSYNC 123456 3 A MX AAAA URI"),
            (99, 'sPf "v=spf1 -all" "another;one"'), (100, 'UINFO "user name"'),
            (101, "UID 4294967295"), (102, "GID 5000"), (104, "NID 20 1234:5678:abcd:ef00"),
            (105, "L32 9 192.0.2.1"), (106, "L64 20 1234:5678:abcd:ef00"), (107, "LP 10 locator"),
            (108, "EUI48 01-02-03-04-05-ff"), (109, "EUI64 F1-02-03-04-05-06-07-08"),
            (256, r'URI ( 10 20 "https://h.test/(p);\097" )'), (258, 'AVC "app=voice"'),
            (261, 'RESINFO "qnamemin" "exterr=15,16"'), (32768, "TA 4660 8 2 abcd"),
            (32769, "DLV 4660 8 2 1234"),
        ]
        lines = ["$ORIGIN zone.test.", "$TTL 15m", "host IN A 192.0.2.1"]
        lines.extend("  IN " + line for _, line in records)
        lines.extend(["$ORIGIN second.test.", "host 1h LP 20 other",
                      "$GENERATE 1-2 node$ 15m URI 1 1 https://h.test/$",
                      "(more IN 15m SPF a(b)c)", r'  ISDN "1234\03256"',
                      "  LP 10 @", "  AFSDB 1 @", "  RT 5 @", "  PX 20 @ remote",
                      r"  KX 10 \@", "  TALINK prev @"])
        long_types = [(16, "TXT"), (56, "NINFO"), (99, "SPF"), (100, "UINFO"), (258, "AVC"), (261, "RESINFO")]
        for n in (255, 256):
            segment = "a" * 254 + r"\098" + "c" * (n-255)
            lines.extend(f'long{n} 5m {name} "{segment}" ""' for _, name in long_types)
        plugins = [dict(type="arbitrary", tag="zone", args=dict(rules=["\n".join(lines)])),
                   sequence("main", "$zone", "debug_print packet", dict(matches="!has_resp", exec="reject 3"))]
        cases = [("host.zone.test", kind, 900) for kind, _ in records]
        cases.extend([("host.second.test", 107, 3600), ("node2.second.test", 256, 900)])
        cases.extend(("more.second.test", kind, 900) for kind in (99, 20, 107, 18, 21, 26, 36, 58))
        cases.extend((f"long{n}.second.test", kind, 300) for n in (255, 256) for kind, _ in long_types)
        def run(binary):
            results = []
            def exchange(client, addr):
                for i, (host, kind, ttl) in enumerate(cases):
                    name = b"".join(bytes([len(label)]) + label.encode() for label in host.split(".")) + b"\0"
                    q = name + struct.pack("!HH", kind, 1)
                    client.sendto(struct.pack("!6H", i, 256, 1, 0, 0, 0) + q, addr)
                    reply = client.recv(4096)
                    header = struct.pack("!6H", i, 0x8180, 1, 1, 0, 0) + q
                    self.assertEqual(reply[:len(header)], header, (binary, kind))
                    rr = reply[len(header):]
                    owner = b"\xc0\x0c" if rr.startswith(b"\xc0\x0c") else name
                    self.assertTrue(rr.startswith(owner))
                    payload = rr[len(owner)+10:]
                    self.assertEqual(rr[len(owner):len(owner)+10], struct.pack("!HHIH", kind, 1, ttl, len(payload)))
                    self.assertTrue(payload)
                    results.append(payload)
            with tempfile.TemporaryDirectory() as folder:
                log = Path(folder) / "debug.log"
                resolve(binary, plugins, [], log=log, exchange=exchange)
                events = [json.loads(line) for line in log.read_text().splitlines()]
                texts = [v["response"] for v in events if "response" in v and v["msg"] == "packet"]
                self.assertEqual(len(texts), len(cases))
                return list(zip(results, texts))
        expected, actual = run(GO), run(RUST)
        for case, a, b in zip(cases, expected, actual):
            with self.subTest(case=case):
                self.assertEqual(a, b)

    def test_arbitrary_record_spelling(self):
        zone = dict(type="arbitrary", tag="zone", args=dict(rules=[
            "\n".join([
                "$ORIGIN zone.test.", "$TTL 10m",
                "dest IN SMIMEA 3 1 1 AaBb", "  SMIMEA 3 1 1 1122",
                "  SMIMEA 3 1 1 ( cC Dd )",
                r'  URI 10 20 "https://h.test/a\.b"',
                r'  URI 10 20 "https://h.test/a\\b"',
                r'  URI 10 20 "https://h.test/a\092b"',
                r'  URI 10 20 "https://h.test/a\032b"',
                r'  URI 10 20 "https://h.test/a\;b"',
                r'  URI 10 20 "https://h.test/a\"b"',
                r'  URI 10 20 "https://h.test/a\001b"',
                "$GENERATE 1-2 n$ SMIMEA 3 1 1 0$Ff",
                "long SMIMEA 3 1 1 " + "Aa"*512,
            ])
        ]))
        lower = dict(type="arbitrary", tag="lower", args=dict(rules=[
            "dest.zone.test. 10m IN SMIMEA 3 1 1 aabb",
            'dest.zone.test. 10m IN URI 10 20 "https://h.test/a.b"']))
        plugins = [
            zone, lower,
            # Keep Go on one shard. At size 64 each shard holds only one key.
            dict(type="cache", tag="store", args=dict(size=32)),
            dict(type="redirect", tag="a", args=dict(rules=["start.test middle.test"])),
            dict(type="redirect", tag="b", args=dict(rules=["middle.test dest.zone.test"])),
            sequence("chain", "$a", "$b", "$zone"),
            sequence("backup", "reject 3"),
            dict(type="fallback", tag="pick", args=dict(primary="chain", secondary="backup")),
            sequence("main", "$store", dict(matches="has_resp", exec="debug_print hit"),
                     dict(matches="!has_resp", exec="$pick"), "debug_print packet"),
        ]

        def check(binary, plugins, questions, hits=0):
            with tempfile.TemporaryDirectory() as folder:
                log = Path(folder) / "zone.log"
                resolve(binary, plugins, questions, log=log)
                events = [json.loads(line) for line in log.read_text().splitlines()]
                self.assertEqual(sum("response" in v and v["msg"] == "hit" for v in events), hits)
                return [v["response"] for v in events if "response" in v and v["msg"] == "packet"]

        questions = [("start.test", kind) for kind in (53, 256)] * 2
        questions += [("n2.zone.test", 53), ("long.zone.test", 53)]
        expected = check(GO, plugins, questions, 2)
        self.assertEqual(len(expected), len(questions))
        self.assertEqual(expected[0].count("\tCNAME\t"), 2)
        self.assertIn("AaBb", expected[0])
        self.assertIn("cCDd", expected[2])
        self.assertIn(r"a\.b", expected[1])
        self.assertIn(r"a\\b", expected[3])
        self.assertIn("02Ff", expected[4])
        self.assertIn("Aa"*512 + " \n", expected[5])
        self.assertEqual(check(RUST, plugins, questions, 2), expected)

        # A replacement must not inherit spelling from the preceding answer.
        for drop in [[], ["drop_resp"]]:
            rules = [zone, lower, sequence("main", "$zone", "debug_print packet",
                                           *drop, "$lower", "debug_print packet")]
            questions = [("dest.zone.test", kind) for kind in (53, 256)]
            expected = check(GO, rules, questions)
            self.assertEqual(len(expected), 4)
            self.assertEqual(check(RUST, rules, questions), expected)

    def test_arbitrary_null_and_final_ttl(self):
        record = "keep.example. 60 IN A 192.0.2.57"
        with tempfile.TemporaryDirectory() as folder:
            src, zone = Path(folder) / "cfg.json", Path(folder) / "data.zone"
            for tail, ok in (("0", True), ("1h30m", True), ("  60", True), ("4294967295", True),
                             ("4294967296", False), ("1.5", False), ("bad", False),
                             ("0\n", False), ("1h\r\n", False), ("60;comment", False),
                             ("0 ", False), ("0\t", False), ("60\r", True), ("1\rh30m", True),
                             ("(60)", True), ("(\n60)", True), ("(60\n)", True), ("(6\n0)", True),
                             ("(60", False), ("60)", False), ("(60)\n", False), ("(60);note", False),
                             ("(", False), ("(\n", False), ("  60\t", True)):
                text = record + "\n" + tail
                zone.write_text(text)
                for args in (dict(rules=text), dict(files=[str(zone)])):
                    src.write_text(json.dumps(dict(plugins=[dict(type="arbitrary", args=args)])))
                    for binary in (GO, RUST):
                        with self.subTest(binary=binary, args=args, tail=tail):
                            p = subprocess.run([binary, "config", "check", "-c", src], cwd=folder,
                                               capture_output=True, env=ENV, timeout=5)
                            self.assertEqual(p.returncode == 0, ok, p.stderr)
            zone.write_text("other.example. 30 IN A 192.0.2.58\r\n1h30m")
            plugins = [dict(type="arbitrary", tag="records", args=dict(
                rules=[None, 0, False, record, True, None], files=[str(zone)])),
                sequence("main", "$records", dict(matches="!has_resp", exec="reject 3"))]
            answers = self.compare(plugins, [("keep.example", 1), ("other.example", 1), ("0", 1)])
            self.assertEqual([(r[-1][0][2], r[-1][1]) for r in answers[:2]],
                             [(60, socket.inet_aton("192.0.2.57")), (30, socket.inet_aton("192.0.2.58"))])
            self.assertEqual(answers[2][0] & 15, 3)

    def test_arbitrary_continued_text(self):
        cases = [("(ab\ncd)", b"\x04abcd"), ("(ab\r\ncd)", b"\x04abcd"),
                 ("(ab\n cd)", b"\x02ab\x02cd"), ("(ab;note\ncd)", b"\x02ab\x02cd")]
        for sep in ("\n", "\r", "\r\n"):
            # Decimal scanner escapes must not inflate the UDP size estimate.
            data = sep.encode() * 120
            cases.append(('"' + sep * 120 + '"', bytes([len(data)]) + data))
            for n in range(4):
                token = '"ab' + "\\" * n + sep + 'cd"'
                joined = b"ab" + b"\\" * (n // 2) + b"cd"
                cases.append(("(" + token[1:-1] + ")", bytes([len(joined)]) + joined))
                if sep == "\r":
                    cases.append((token[1:-1], bytes([len(joined)]) + joined))
                data = b"ab" + b"\\" * (n // 2) + sep.encode() + b"cd"
                cases.append((token, bytes([len(data)]) + data))
        for token, expected in cases:
            def exchange(client, addr):
                question = b"\x04test\0\0\x10\0\x01"
                client.sendto(struct.pack("!6H", 1, 256, 1, 0, 0, 0) + question, addr)
                reply = client.recv(2048)
                pos = 12 + len(question)
                pos += 2 if reply[pos] == 192 else len(question) - 4
                self.assertEqual(struct.unpack_from("!HHIH", reply, pos), (16, 1, 60, len(expected)))
                self.assertEqual(reply[pos+10:], expected)
            plugins = [dict(type="arbitrary", tag="zone", args=dict(rules=["test. 60 IN TXT " + token])),
                       sequence("main", "$zone")]
            for binary in (GO, RUST):
                with self.subTest(binary=binary, token=token):
                    resolve(binary, plugins, [], exchange=exchange)

    def test_arbitrary_owner_labels(self):
        cases = []
        for owner, ok in ((".", True), ("..", False), (".test.", False), ("a..test.", False),
                          ("test..", False), (r"a\..test.", True), (r"a\\..test.", False),
                          (r"a\046.test.", True), (r"\..", True), ("a" * 64 + ".", False),
                          ("@", False), ("relative", False), ("$ORIGIN test.\n@", True),
                          ("$ORIGIN test.\nrelative", True), ("$ORIGIN test.\na..test", False)):
            cases.extend((owner + rest, ok) for rest in (" A 192.0.2.1", " 1h IN ", " IN 30"))
        for tail, ok in (("", False), (" ", True), ("\t", True), ("\n", False),
                         (" IN", False), (" IN ", True), (" 30m ", True), (" 30m\n", False),
                         (" 60 in", False), (" in 3", True), (" 3 IN ", True), (" 0 1 ", False),
                         (" IN IN ", False), (" 60 in A", False), (" 3 ;note", False),
                         (" IN HS ", False), (" IN HS", True), (" HS HS ", False),
                         (" ch hs ", False), (" ANY HS ", True), (" ANY DS ", True),
                         (" class3 ", True), (" CLASS65536 ", False), (" 1bad ", False)):
            cases.append(("x." + tail, ok))
        cases.extend([("$GENERATE 1-2 a$..test. IN A 192.0.2.$", False),
                      (" IN 5", True), (" 5 HS ", True), (" 5 HS", False)])
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "cfg.json"
            for rule, ok in cases:
                plugin = dict(type="arbitrary", args=dict(rules=[rule]))
                src.write_text(json.dumps(dict(plugins=[plugin])))
                for binary in (GO, RUST):
                    with self.subTest(binary=binary, rule=rule):
                        p = subprocess.run([binary, "config", "check", "-c", src], cwd=folder,
                                           capture_output=True, env=ENV, timeout=5)
                        self.assertEqual(p.returncode == 0, ok, p.stderr)
        plugins = [dict(type="arbitrary", tag="zone", args=dict(
            rules=["keep. 30 IN A 192.0.2.2\nskip. IN 5"])),
            sequence("main", "$zone", dict(matches="!has_resp", exec="reject 3"))]
        keep, skip = self.compare(plugins, [("keep", 1), ("skip", 1)])
        self.assertEqual(keep[-1][1], socket.inet_aton("192.0.2.2"))
        self.assertEqual(skip[0] & 15, 3)

    def test_arbitrary_initial_indentation(self):
        for prefix, ttl in (("", 180), ("$ORIGIN example.\n", 180), ("$TTL 45\n", 45),
                            ("$GENERATE 1-2 host$. A 192.0.2.$\n", 180)):
            records = (prefix + " 50 IN A 192.0.2.3\n  3m IN TXT \"ab\\065\"\n"
                       "keep. IN A 192.0.2.55\n IN AAAA 2001:db8::55")
            plugins = [dict(type="arbitrary", tag="zone", args=dict(
                rules=["old. 10 IN A 192.0.2.2", records])),
                sequence("main", "$zone", dict(matches="!has_resp", exec="reject 3"))]

            def exchange(client, addr):
                for kind in (1, 16):
                    client.sendto(struct.pack("!6HBHH", 1, 256, 1, 0, 0, 0, 0, kind, 1), addr)
                    reply = struct.unpack_from("!6H", client.recv(2048))
                    self.assertEqual((reply[1] & 15, reply[3]), (3, 0))

            for binary in (GO, RUST):
                with self.subTest(binary=binary, prefix=prefix):
                    a, aaaa, old, origin = resolve(binary, plugins, [
                        ("keep", 1), ("keep", 28), ("old", 1), ("example", 1)], exchange=exchange)
                    self.assertEqual(a[-1], ((1, 1, ttl, 4), socket.inet_aton("192.0.2.55")))
                    self.assertEqual(aaaa[-1], ((28, 1, ttl, 16), socket.inet_pton(socket.AF_INET6, "2001:db8::55")))
                    self.assertEqual(old[2], 1)
                    self.assertEqual(origin[0] & 15, 3)
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "cfg.json"
            for text in (" A bad", " 3m IN AAAA not-an-address", " IN NS @",
                         " $GENERATE 1-2 host$. A 192.0.2.$",
                         "old. IN A 192.0.2.5\n\t$generate 1-2 host$. A 192.0.2.$"):
                src.write_text(json.dumps(dict(plugins=[dict(type="arbitrary", args=dict(rules=[text]))])))
                for binary in (GO, RUST):
                    with self.subTest(binary=binary, text=text):
                        p = subprocess.run([binary, "config", "check", "-c", src], cwd=folder,
                                           capture_output=True, env=ENV, timeout=5)
                        self.assertNotEqual(p.returncode, 0)

    def test_arbitrary_omitted_data(self):
        # Query every type separately, preserving zero-length responses
        # and the fixed-width fields in otherwise empty records.
        samples = [
            ("A", 1, 0), ("NS", 2, 0), ("MD", 3, 0), ("MF", 4, 0),
            ("CNAME", 5, 0), ("SOA", 6, 20), ("MB", 7, 0), ("MG", 8, 0),
            ("MR", 9, 0), ("NULL", 10, 0), ("PTR", 12, 0), ("HINFO", 13, 2),
            ("MINFO", 14, 0), ("MX", 15, 2), ("TXT", 16, 0), ("RP", 17, 0),
            ("AFSDB", 18, 2), ("X25", 19, 1), ("ISDN", 20, 2), ("RT", 21, 2),
            ("NSAP-PTR", 23, 0), ("SIG", 24, 18), ("KEY", 25, 4), ("PX", 26, 2),
            ("GPOS", 27, 3), ("AAAA", 28, 0), ("LOC", 29, 16), ("NXT", 30, 0),
            ("EID", 31, 0), ("NIMLOC", 32, 0), ("SRV", 33, 6), ("ATMA", 34, 0),
            ("NAPTR", 35, 7), ("KX", 36, 2), ("CERT", 37, 5), ("DNAME", 39, 0),
            ("APL", 42, 0), ("DS", 43, 4), ("SSHFP", 44, 2), ("IPSECKEY", 45, 3),
            ("RRSIG", 46, 18), ("NSEC", 47, 0), ("DNSKEY", 48, 4), ("DHCID", 49, 0),
            ("NSEC3", 50, 6), ("NSEC3PARAM", 51, 5), ("TLSA", 52, 3), ("SMIMEA", 53, 3),
            ("HIP", 55, 4), ("NINFO", 56, 0), ("RKEY", 57, 4), ("TALINK", 58, 0),
            ("CDS", 59, 4), ("CDNSKEY", 60, 4), ("OPENPGPKEY", 61, 0), ("CSYNC", 62, 6),
            ("ZONEMD", 63, 6), ("SVCB", 64, 2), ("HTTPS", 65, 2), ("SPF", 99, 0),
            ("UINFO", 100, 1), ("UID", 101, 4), ("GID", 102, 4), ("UNSPEC", 103, 0),
            ("NID", 104, 10), ("L32", 105, 2), ("L64", 106, 10), ("LP", 107, 2),
            ("EUI48", 108, 6), ("EUI64", 109, 8), ("NXNAME", 128, 0), ("TKEY", 249, 16),
            ("IXFR", 251, 0), ("AXFR", 252, 0), ("MAILB", 253, 0), ("MAILA", 254, 0),
            ("URI", 256, 4), ("CAA", 257, 2), ("AVC", 258, 0), ("AMTRELAY", 260, 2),
            ("RESINFO", 261, 0), ("TA", 32768, 4), ("DLV", 32769, 4), ("TYPE65280", 65280, 0),
        ]
        rules = [f"test. 40 IN {name} " for name, _, _ in samples]
        plugins = [dict(type="arbitrary", tag="zone", args=dict(rules=rules)), sequence("main", "$zone")]

        def exchange(client, addr):
            for name, code, size in samples:
                q = b"\x04test\0" + struct.pack("!HH", code, 1)
                client.sendto(struct.pack("!6H", 1, 256, 1, 0, 0, 0) + q, addr)
                data = client.recv(2048)
                self.assertEqual(struct.unpack_from("!HH", data, 4), (1, 1), name)
                pos = 12 + len(q)
                pos += 2 if data[pos] == 192 else 6
                self.assertEqual(struct.unpack_from("!HHIH", data, pos), (code, 1, 40, size), name)
                self.assertEqual(data[pos+10:], bytes(size), name)

        for binary in (GO, RUST):
            with self.subTest(binary=binary):
                resolve(binary, plugins, [], exchange=exchange)

        with tempfile.TemporaryDirectory() as folder:
            src, zone = Path(folder) / "cfg.json", Path(folder) / "data.zone"
            for tail, ok in (("A", False), ("A ", True), ("A\n", True), ("A \n", False),
                             ("A ;note", False), ("TXT ;note", True), ("TXT\n", True),
                             ("A\nnext. A 192.0.2.1", False), ("A\t", True), ("TYPE1\n", False),
                             ("TYPE1 ", True), ("DS ", True), ("MD ", True), ("MX ", True),
                             ("ANY\n", True), ("ANY ", False), ("A\n()", True),
                             ("A\n\r", True), ("A\n(())", True), ("A\n(", False),
                             ("A wrong", False), ("TYPE1 \\# 1 ff\ntest. 40 IN A ", False)):
                text = "keep. 30 IN A 192.0.2.2\ntest. 40 IN " + tail
                zone.write_text(text)
                for args in (dict(rules=[text]), dict(files=[str(zone)])):
                    src.write_text(json.dumps(dict(plugins=[dict(type="arbitrary", args=args)])))
                    for binary in (GO, RUST):
                        with self.subTest(binary=binary, tail=tail, args=args):
                            p = subprocess.run([binary, "config", "check", "-c", src], cwd=folder,
                                               capture_output=True, env=ENV, timeout=5)
                            self.assertEqual(p.returncode == 0, ok, p.stderr)

        plugins = [dict(type="arbitrary", tag="zone", args=dict(
            rules=["zero. h IN A 192.0.2.1", "minute. IN h1m A 192.0.2.2"])), sequence("main", "$zone")]
        zero, minute = self.compare(plugins, [("zero", 1), ("minute", 1)])
        self.assertEqual((zero[-1][0][2], minute[-1][0][2]), (0, 60))

    def test_arbitrary_header_units_and_classes(self):
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "cfg.json"
            for rule, ok in (("$TTL DS", True), ("$TTL MD;note", True), ("$TTL HS\n", True),
                             ("$TTL DS\n", False), ("$TTL MD \n", False), ("$TTL HS \n", False),
                             ("$TTL (;note\nDS)\nx. A 192.0.2.1", False),
                             ("x. IN (;note\nA)\n", True), ("x. IN (;note\nA);last\n", False),
                             ("$TTL h\nx. A 192.0.2.1", True), ("x. ANY A ", False),
                             ("x. ANY A\n", False), ("x. ANY\n", True), ("x. CS MD ", True),
                             ("x. SOA ns. mb. 1 h md hs ds", True)):
                src.write_text(json.dumps(dict(plugins=[dict(type="arbitrary", args=dict(rules=[rule]))])))
                for binary in (GO, RUST):
                    with self.subTest(binary=binary, rule=rule):
                        p = subprocess.run([binary, "config", "check", "-c", src], cwd=folder,
                                           capture_output=True, env=ENV, timeout=5)
                        self.assertEqual(p.returncode == 0, ok, p.stderr)
        plugins = [dict(type="arbitrary", tag="zone", args=dict(rules=["test. h1m CS A 192.0.2.6"])),
                   sequence("main", "$zone")]

        def exchange(client, addr):
            q = b"\x04test\0" + struct.pack("!HH", 1, 2)
            client.sendto(struct.pack("!6H", 1, 256, 1, 0, 0, 0) + q, addr)
            reply = client.recv(2048)
            self.assertEqual(struct.unpack_from("!HHIH", reply, len(reply)-14), (1, 2, 60, 4))
            self.assertEqual(reply[-4:], socket.inet_aton("192.0.2.6"))

        for binary in (GO, RUST):
            with self.subTest(binary=binary):
                resolve(binary, plugins, [], exchange=exchange)

    def test_arbitrary_target_names(self):
        self.compare_zone_samples({
            2: "NS 東京.", 5: "CNAME café.", 15: "MX 10 邮件.", 23: "NSAP-PTR 名.",
            33: "SRV 1 2 3 目标.", 39: "DNAME 转发", 58: "TALINK 首. 尾.", 65: "HTTPS 0 站点.",
        })
        self.compare_zone_samples({
            5: "TYPE5 café.", 15: "type15 10 邮件.", 23: "TYPE23 名.", 33: "TYPE33 1 2 3 目标.",
            58: "TYPE58 首. 尾.", 65: "TYPE65 0 站点.", 16: 'TYPE16 "text..@..test"',
        })
        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "cfg.json"
            for template in ("CNAME {}", "MX 5 {}", "SOA primary. {} 1 2 3 4 5",
                             "SRV 1 2 3 {}", "SVCB 1 {}", "NSAP-PTR {}", "PX 1 {} next.",
                             "TYPE5 {}", "TYPE15 10 {}", "TYPE6 {} person. 1 2 3 4 5"):
                for value, ok in (("bad..name.", False), ("tail..", False), (r"a\\..test.", False),
                                  ('"host."', False), (r"escaped\..test.", True), ("é.", True)):
                    rule = "test. IN " + template.format(value)
                    plugin = dict(type="arbitrary", args=dict(rules=[rule]))
                    src.write_text(json.dumps(dict(plugins=[plugin])))
                    for binary in (GO, RUST):
                        with self.subTest(binary=binary, rule=rule):
                            p = subprocess.run([binary, "config", "check", "-c", src], cwd=folder,
                                               capture_output=True, env=ENV, timeout=5)
                            self.assertEqual(p.returncode == 0, ok, p.stderr)

    def test_arbitrary_owner_spelling(self):
        for text, label, matches in (("A", b"a", True), (r"\097", b"a", False),
                                     (r"\A", b"a", False), (r"a\ b", b"a b", True),
                                     (r"a\032b", b"a b", False), (r"ab\.", b"ab.", True),
                                     (r"ab\046", b"ab.", False), ("é", "é".encode(), False),
                                     (r"\195\169", "é".encode(), True),
                                     (r"a\@b", b"a@b", True), ("a@b", b"a@b", False)):
            records = (f"{text}. 10 IN A 192.0.2.1\n IN AAAA 2001:db8::1\n"
                       f"$ORIGIN {text}.\nchild IN A 192.0.2.2\n"
                       "$GENERATE 1-1 node$ IN A 192.0.2.$\nkeep. IN A 192.0.2.3")
            plugins = [dict(type="arbitrary", tag="zone", args=dict(rules=[records])),
                       sequence("main", "$zone", dict(matches="!has_resp", exec="reject 3"))]

            def exchange(client, addr):
                for prefix, code in ((b"", 1), (b"", 28), (b"\x05child", 1), (b"\x05node1", 1)):
                    q = prefix + bytes([len(label)]) + label + b"\0" + struct.pack("!HH", code, 1)
                    client.sendto(struct.pack("!6H", 1, 256, 1, 0, 0, 0) + q, addr)
                    h = struct.unpack_from("!6H", client.recv(2048))
                    self.assertEqual((h[1] & 15, h[3]), (0, 1) if matches else (3, 0), (prefix, code))

            for binary in (GO, RUST):
                with self.subTest(text=text, binary=binary):
                    keep, = resolve(binary, plugins, [("keep", 1)], exchange=exchange)
                    self.assertEqual(keep[-1], ((1, 1, 10, 4), socket.inet_aton("192.0.2.3")))

        with tempfile.TemporaryDirectory() as folder:
            src = Path(folder) / "cfg.json"
            for value, ok in (("typezone. ", False), ("CLASSroom.\t", False),
                              ("typezone.", True), ("CLASSroom.;note", True), ("@", False)):
                rule = "$ORIGIN " + value + "\n@ IN A 192.0.2.1"
                src.write_text(json.dumps(dict(plugins=[dict(type="arbitrary", args=dict(rules=[rule]))])))
                for binary in (GO, RUST):
                    with self.subTest(binary=binary, rule=rule):
                        p = subprocess.run([binary, "config", "check", "-c", src], cwd=folder,
                                           capture_output=True, env=ENV, timeout=5)
                        self.assertEqual(p.returncode == 0, ok, p.stderr)
            for name in ("bad..test.", '"quoted."', r"escaped\\..name."):
                for rule in (f"{name} A 192.0.2.1", f"$ORIGIN {name}\n@ A 192.0.2.1"):
                    src.write_text(json.dumps(dict(plugins=[dict(type="arbitrary", args=dict(rules=[rule]))])))
                    for binary in (GO, RUST):
                        with self.subTest(binary=binary, rule=rule):
                            p = subprocess.run([binary, "config", "check", "-c", src], cwd=folder,
                                               capture_output=True, env=ENV, timeout=5)
                            self.assertNotEqual(p.returncode, 0)

    def test_arbitrary_lowercase_owner(self):
        for text, lower in (("K", "k"), ("İ", "i"), ("AKz", "akz")):
            records = (f"{text}. 40 IN A 192.0.2.3\n$ORIGIN {text}.\n$ORIGIN @\n"
                       "child IN A 192.0.2.4\n IN AAAA 2001:db8::4")
            plugins = [dict(type="arbitrary", tag="zone", args=dict(rules=[records])),
                       sequence("main", "$zone", dict(matches="!has_resp", exec="reject 3"))]

            def exchange(client, addr):
                for prefix, kind in ((b"", 1), (b"\x05child", 1), (b"\x05child", 28)):
                    name = prefix + bytes([len(lower)]) + lower.encode() + b"\0"
                    q = name + struct.pack("!HH", kind, 1)
                    client.sendto(struct.pack("!6H", 1, 256, 1, 0, 0, 0) + q, addr)
                    reply = client.recv(2048)
                    self.assertEqual(struct.unpack_from("!H", reply, 6), (1,))
                    owner, pos = self.read_wire_name(reply, 12+len(q))
                    self.assertEqual(owner, ([b"child"] if prefix else []) + [text.encode()])
                    self.assertEqual(struct.unpack_from("!HHI", reply, pos), (kind, 1, 40))

            for binary in (GO, RUST):
                with self.subTest(binary=binary, text=text):
                    resolve(binary, plugins, [], exchange=exchange)

    def test_arbitrary_zone(self):
        with tempfile.TemporaryDirectory() as folder:
            zone = Path(folder) / "data.zone"
            zone.write_text("$ORIGIN example.\n$TTL 90\nlocal IN A 192.0.2.1\n  60 IN AAAA 2001:db8::1\n")
            plugins = [
                dict(type="arbitrary", tag="records",
                     args=dict(rules=["other.example. IN A 192.0.2.2"], files=[str(zone)])),
                sequence("main", "$records", dict(matches="!has_resp", exec="reject 3"))
            ]
            answers = self.compare(plugins, [("LOCAL.example", 1), ("local.example", 28),
                                             ("other.example", 1), ("other.example", 28)])
            self.assertEqual([item[-1][0][2] for item in answers[:3]], [90, 60, 3600])
            self.assertEqual(answers[3][0] & 15, 3)

    def test_arbitrary_directives(self):
        with tempfile.TemporaryDirectory() as folder:
            f = Path(folder) / "local.zone"
            f.write_text("$TTL 1h\nlocal.example. A 192.0.2.1\nnext.example. IN 1h30m A 192.0.2.2")
            plugins = [
                dict(type="arbitrary", tag="zone", args=dict(
                    files=str(f), rules="$GENERATE 3-7/2 node${1,2,d}.example. 15m A 192.0.2.$")),
                sequence("main", "$zone", dict(matches="!has_resp", exec="reject 3"))
            ]
            answers = self.compare(plugins, [(s+".example", 1) for s in
                                              ("local","next","node04","node05","node08")])
            self.assertEqual([a[-1][0][2] if a[-1] else None for a in answers],
                             [3600,5400,900,None,900])

    def test_arbitrary_generation_scope(self):
        rules = """; 192.0.2.1 note
$ORIGIN 168.192.in-addr.arpa.
$TTL 90;comment
old A 192.0.2.1
$GENERATE 1-2 new$ A (
  192.0.2.$ )
    AAAA 2001:db8::1"""
        plugins = [dict(type="arbitrary", tag="zone", args=dict(rules=rules)),
                   sequence("main", "$zone", dict(matches="!has_resp", exec="reject 3"))]
        result = self.compare(plugins, [("new1.168.192.in-addr.arpa",1),
                                        ("old.168.192.in-addr.arpa",28)])
        self.assertEqual([r[-1][0][2] for r in result], [3600,90])

    def test_nonpositive_rate_default(self):
        with tempfile.TemporaryDirectory() as folder:
            for ext, raw in (("yaml", "plugins: [{type: rate_limiter, args: {qps: -.Inf}}]"),
                             ("toml", "[[plugins]]\ntype = 'rate_limiter'\nargs.qps = -inf"),
                             ("json", '{"plugins":[{"type":"rate_limiter","args":{"qps":"-Infinity"}}]}')):
                path = Path(folder) / f"rate.{ext}"
                path.write_text(raw + "\n")
                for binary in (GO, RUST):
                    with self.subTest(ext=ext, binary=binary):
                        p = subprocess.run([binary, "config", "check", "-c", path], env=ENV,
                                           capture_output=True, timeout=5)
                        self.assertEqual(p.returncode, 0, p.stderr)

    def test_client_limit(self):
        for mask in (24, 32):
            plugins = [
                dict(type="rate_limiter", tag="limit", args=dict(qps=0.01, burst=2, mask4=mask)),
                sequence("main", dict(matches=["qname skipped.test", "$limit"], exec="reject 3"),
                         dict(matches="!$limit", exec="reject 5"), "black_hole 192.0.2.1"),
            ]
            result = self.compare(plugins, [(f"q{i}.test", 1) for i in range(4)])
            self.assertEqual([r[0] & 15 for r in result], [0, 0, 5, 5])

    def test_cache_import_responses(self):
        import io

        def dump(data, name="mosdns_cache_v3"):
            stream = io.BytesIO()
            with gzip.GzipFile(fileobj=stream, filename=name, mode="wb", mtime=0) as writer:
                writer.write(data)
            return stream.getvalue()

        def length(n):
            return struct.pack(">Q", n)

        empty = dump(b"")
        samples = [
            b"", b"1", b"not a gzip", b"x"*26, empty[:10], empty[:21], empty[:-1], empty[:-9],
            empty[:-8]+b"\x01"+empty[-7:], gzip.compress(b""), dump(b"", "v0"), dump(b"", "ø"),
            empty, dump(b"1"), dump(b"1234567"), dump(length(0)), dump(length(1)),
            dump(length(11)+b"00"), dump(length(1048577)), dump(length(1)+b"\xff"),
            dump(length(2)+b"\x0a\x00"), empty+b"?", empty+empty,
        ]
        for n in [511, 512]:
            samples.append(dump(b"", "a"*n))
            # Insert FCOMMENT after the existing FNAME.
            end = empty.index(b"\0", 10) + 1
            samples.append(empty[:3] + bytes([empty[3] | 16]) + empty[4:end] + b"a"*n + b"\0" + empty[end:])
        samples.extend(empty + data for data in samples[-4:])
        samples.append(dump(length(1)[:3]) + dump(length(1)[3:] + b"\xff", "v2"))
        question = bytes.fromhex("000000000001000000000000")
        messages = [bytes(n) for n in range(13)] + [question]
        messages += [question + tail for tail in (
            b"\x03", b"\x02a", b"\0", b"\0\0", b"\0\0\x01", b"\0\0\x01\0", b"\0\0\x01\0\x01",
            b"\xc0", b"\xc0\xff", b"\x80", b"\x40", b"\x01a\x40", b"\xc0\x0c",
        )]
        # The DNS payload is checked even without a valid key or expiry.
        # Exercise complete fields, truncated integers and excess bytes
        # in each section, without importing anything into the live cache.
        fields = [(kind, bytes(n)) for kind, (end, _) in self.fixed_prefixes().items()
                  for n in range(end+1)]
        fields += [(kind, bytes(self.fixed_prefixes()[kind][0]+1))
                   for kind in (29, 101, 102, 104, 105, 106, 108, 109)]
        fields += [(50, b"\1\0\0\1"+s) for s in (b"\1x", b"\2x", b"\0\2x", b"\0\0\0\1")]
        fields += [(51, b"\1\0\0\1"+s) for s in (b"\2x", b"\1xy")]
        fields += [(kind, prefix+tail)
                     for kind, prefix in [(30, b"\0"), (47, b"\0"), (30, b"\xc0\x0c"), (47, b"\xc0\x0c"), (50, bytes(6)), (62, bytes(6)), (62, bytes(4)+b"\xff\xff")]
                     for tail in (b"", b"\0\1\x40", b"\0", b"\0\0", b"\0\2\x01", b"\0\x21"+bytes(33), b"\1\1\x40\1\1\x40", b"\1\1\x40\0\1\x40")]
        fields += [(kind, data) for kind in (30,47) for data in (b"\1", b"\3x", b"\xc0", b"\xc0\xff", b"\xc0\x22", b"\x80", b"\x40")]
        valid_hip, bad_hip = self.hip_rendezvous_cases()
        fields += valid_hip + bad_hip
        fields += [(55, self.hip_pointer_chain(34, n)) for n in (126, 127)]
        valid_gateways, bad_gateways = self.gateway_cases()
        fields += valid_gateways + bad_gateways
        for i, (kind, body) in enumerate(fields):
            q = b"\x04test\0"+struct.pack("!HH", kind, 1)
            rr = struct.pack("!HHHIH", 0xc00c, kind, 1, 120, len(body))+body
            messages.append(struct.pack("!6H", 0, 0x8180, 1, i%3 == 0, i%3 == 1, i%3 == 2)+q+rr)
        def varint(n):
            return bytes([n]) if n < 128 else bytes([128 | (n & 127)]) + varint(n >> 7)
        for msg in messages:
            # CacheDumpBlock.entries[0].msg, without a usable key or expiration.
            encoded = bytes([18])+varint(len(msg))+msg
            entry = bytes([10])+varint(len(encoded))+encoded
            samples.append(dump(length(len(entry)) + entry))

        def run(binary):
            rows = []
            def check(port):
                def call(path, data=None):
                    c = HTTPConnection("127.0.0.1", port, timeout=3)
                    try:
                        c.request("GET" if data is None else "POST", "/plugins/store/"+path, data)
                        r = c.getresponse()
                        return r.status, r.getheader("Content-Type"), r.getheader("X-Content-Type-Options"), r.read()
                    finally:
                        c.close()
                before = gzip.decompress(call("dump")[3])
                self.assertIn(b"cached.test.", before)
                for data in samples:
                    status, mime, nosniff, message = call("load_dump", data)
                    # Go protobuf alternates between a space and a non-breaking space.
                    rows.append((status, mime, nosniff, message.replace(b"proto:\xc2\xa0", b"proto: ")))
                self.assertEqual(gzip.decompress(call("dump")[3]), before)

            plugins = [dict(type="cache", tag="store"),
                       sequence("main", "$store", "black_hole 192.0.2.1")]
            resolve(binary, plugins, [("cached.test", 1)], after=check)
            return rows

        go, rust = run(GO), run(RUST)
        for i, (expected, actual) in enumerate(zip(go, rust, strict=True)):
            with self.subTest(sample=i):
                self.assertEqual(actual, expected)

    def test_cache_http_api(self):
        def plugins(ip):
            return [dict(type="cache", tag="team/store", args=dict(size=1024)),
                    sequence("main", "$team/store", dict(matches="has_resp", exec="accept"),
                             f"black_hole {ip}")]
        def call(port, endpoint, method="GET", payload=None, status=200):
            client = HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                client.request(method, "/plugins/team/store/" + endpoint, payload)
                resp = client.getresponse()
                data = resp.read()
                self.assertEqual(resp.status, status, data)
                if endpoint == "dump" and status == 200:
                    self.assertEqual(resp.getheader("Content-Type"), "application/octet-stream")
                return data
            finally:
                client.close()
        for writer, reader in [(RUST, GO), (GO, RUST)]:
            with self.subTest(writer=writer):
                snapshots = []
                def export(port):
                    self.assertEqual(call(port, "flush", "HEAD"), b"")
                    data = call(port, "dump")
                    self.assertEqual(data[:2], b"\x1f\x8b")
                    snapshots.append(data)
                    call(port, "flush")
                    self.assertLess(len(call(port, "dump")), len(data))
                def load(port):
                    call(port, "load_dump", "POST", snapshots[0])
                    if reader == RUST:
                        call(port, "load_dump", "POST", snapshots[0][:-4], 400)
                        call(port, "load_dump", "POST", b"invalid", 400)
                queries = [("cached.test", 1)]
                resolve(writer, plugins("192.0.2.1"), queries, after=export)
                result = resolve(reader, plugins("192.0.2.2"), queries, before=load)
                self.assertEqual(result[0][-1][-1], socket.inet_aton("192.0.2.1"))

    def test_cache_file_interoperability(self):
        for writer, reader in [(RUST, GO), (GO, RUST), (RUST, RUST)]:
            with self.subTest(writer=writer, reader=reader), tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "cache.dump"
                def plugins(address, nx):
                    return [
                        dict(type="cache", tag="store",
                             args=dict(size=1024, dump_file=str(path), nxdomain_ttl=nx)),
                        sequence("main", "$store", dict(matches="has_resp", exec="accept"),
                                 dict(matches="qname negative.test", exec="reject 3" if nx else "reject 5"),
                                 "black_hole " + address + " 2001:db8::1"),
                    ]
                queries = [("MiXeD.test", 1), ("negative.test", 1), ("mixed.test", 28)]
                first = resolve(writer, plugins("192.0.2.10", 30), queries, dump_path=path)
                after = resolve(reader, plugins("192.0.2.20", 0), queries + [("new.test", 1)])
                self.assertEqual(after[0][-1][1], first[0][-1][1])
                self.assertGreater(after[0][-1][0][2], 0)
                self.assertEqual(after[1][0] & 15, 5)
                self.assertEqual(after[2][-1][1], first[2][-1][1])
                self.assertEqual(after[3][-1][1], bytes([192, 0, 2, 20]))

    def test_empty_domain_patterns(self):
        # A leading colon selects each plugin's default matcher. An
        # explicit empty full match is specific to the DNS root.
        domains = [b"\0", b"\x05local\x04test\0", b"\x01a\x05local\x04test\0", b"\x05other\0"]
        for expr in ["full:", "domain:", "keyword:", "regexp:", ":", ":local.test", "", None]:
            for mode in ["set", "inline", "hosts", "redirect"]:
                if not expr and mode != "set":
                    continue
                with self.subTest(mode=mode, expr=expr):
                    exact = mode in ("hosts", "redirect")
                    if expr == ":local.test":
                        hits = [False, True, not exact, False]
                    elif expr == "full:" or (expr == ":" and exact):
                        hits = [True, False, False, False]
                    else:
                        hits = [True] * 4
                    if mode == "hosts":
                        plugins = [dict(type="hosts", tag="h", args=dict(entries=[expr + " 192.0.2.1"])),
                                   sequence("main", "$h", dict(matches="!has_resp", exec="reject 5"))]
                    elif mode == "redirect":
                        plugins = [dict(type="redirect", tag="alias", args=dict(rules=[expr + " target.test"])),
                                   sequence("main", "$alias",
                                            dict(matches="qname full:target.test", exec="reject 3"), "reject 5")]
                    else:
                        plugins = [] if mode == "inline" else [
                            dict(type="domain_set", tag="d", args=dict(exps=[expr]))]
                        plugins.append(sequence("main",
                            dict(matches="qname " + (expr if mode == "inline" else "$d"), exec="reject 3"),
                            "reject 5"))

                    def exchange(client, addr):
                        for i, (name, hit) in enumerate(zip(domains, hits)):
                            query = struct.pack("!6H", i, 256, 1, 0, 0, 0) + name + struct.pack("!HH", 1, 1)
                            client.sendto(query, addr)
                            reply, peer = client.recvfrom(2048)
                            self.assertEqual(peer, addr)
                            self.assertEqual(reply[:2], query[:2])
                            self.assertEqual(reply[12:len(query)], query[12:])
                            self.assertEqual(reply[3] & 15, (0 if mode == "hosts" else 3) if hit else 5)
                            if hit and mode == "hosts":
                                self.assertEqual(reply[-4:], socket.inet_aton("192.0.2.1"))
                    for binary in [GO, RUST]:
                        resolve(binary, plugins, [], exchange=exchange)

    def test_empty_host_pattern_precedence(self):
        # Exact and longest suffix matches take priority regardless of
        # insertion order. Avoid ties between Go map entries.
        entries = ["full:one.test 192.0.2.1", "domain:test 192.0.2.2",
                   "domain: 192.0.2.3", "regexp: 192.0.2.4", "keyword: 192.0.2.5"]
        for start in (0, 3, 4):
            for rules in (entries[start:], entries[start:][::-1]):
                with self.subTest(rules=rules):
                    result = self.compare([
                        dict(type="hosts", tag="h", args=dict(entries=rules)),
                        sequence("main", "$h", dict(matches="!has_resp", exec="reject 5")),
                    ], [("one.test", 1), ("a.one.test", 1), ("other", 1)])
                    expected = [1, 2, 3] if not start else [start + 1] * 3
                    self.assertEqual([row[-1][1][-1] for row in result], expected)

    def test_set_null_items(self):
        with tempfile.TemporaryDirectory() as folder:
            names = Path(folder) / "domains"
            addresses = Path(folder) / "addresses"
            names.write_text("full:local.test\n")
            addresses.write_text("127.0.0.0/8\n")
            for exps, expected in ((None, [3, 5]), ([], [3, 5]), ([None], [3, 3])):
                plugins = [
                    dict(type="domain_set", tag="names", args=dict(
                        exps=exps, files=[None, str(names), None])),
                    dict(type="ip_set", tag="clients", args=dict(files=[None, str(addresses), None])),
                    sequence("main", dict(matches=["client_ip $clients", "qname $names"],
                                          exec="reject 3"), "reject 5"),
                ]
                replies = self.compare(plugins, [("local.test", 1), ("unrelated.test", 1)])
                self.assertEqual([reply[0] & 15 for reply in replies], expected)
            path = Path(folder) / "test.yaml"
            for kind, args in (("ip_set", {"ips": [None]}), ("domain_set", {"sets": [None]}),
                               ("domain_set", {"exps": [{}]}), ("ip_set", {"files": [[]]})):
                path.write_text(json.dumps(dict(plugins=[dict(type=kind, args=args)])))
                for binary in (GO, RUST):
                    result = subprocess.run([binary, "config", "check", "-c", path], cwd=folder,
                                            capture_output=True, timeout=4, env=ENV)
                    self.assertNotEqual(result.returncode, 0, (kind, args, binary))

    def test_domain_and_ip_sets(self):
        with tempfile.TemporaryDirectory() as folder:
            text = Path(folder) / "names"
            text.write_text("# mixed text list\nfull:text.test # comment\n")
            ips = Path(folder) / "ips"
            ips.write_text("192.0.2.0/24\n2001:db8::/32\n")
            providers = [
                dict(type="domain_set", tag="base", args=dict(files=[str(text)],
                     exps=["keyword:needle", "domain:example.test", "regexp:^x[0-9]+[.]test$"])),
                dict(type="domain_set", tag="sites", args=dict(sets=["base"], exps=["full:local.test"])),
                dict(type="ip_set", tag="client", args=dict(ips=["127.0.0.0/8"])),
                dict(type="ip_set", tag="answer", args=dict(files=[str(ips)])),
            ]
            names = ["a.example.test", "local.test", "tExt.test", "x51.test", "ANeedle.test",
                     "a.local.test", "a.text.test", "notexample.test", "xA.test"]
            results = self.compare([*providers, sequence("main",
                dict(matches=["client_ip $client", "qname $sites"], exec="black_hole 192.0.2.1 2001:db8::1"),
                dict(matches="resp_ip $answer", exec="accept"), "reject 3")],
                [(name, qt) for name in names for qt in (1, 28)])
            self.assertEqual([r[0] & 15 for r in results], [0] * 10 + [3] * 8)

    def test_large_exact_domain_regexps(self):
        # Compiling these as one RegexSet exceeded its 10 MiB limit.
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sites.txt"
            path.write_text("".join(f"regexp:^name{i:05}[.]test$\n" for i in range(30000)))
            sites = dict(type="domain_set", tag="sites", args=dict(files=[str(path)], exps=[
                r"regexp:^UPPER[.]test$", r"regexp:^end[.]test\.$", r"regexp:\Aother\.test\z",
                r"regexp:^(?i:MIXED)[.]test$", r"regexp:^wild.[.]test$", "full:local.test"]))
            names = ["name00000.test", "NAME12345.test", "name29999.test", "other.test",
                     "mixed.test", "wildc.test", "local.test", "name30000.test", "x.name00000.test",
                     "name29999.test.x", "upper.test", "end.test"]
            results = self.compare([sites, sequence("main",
                dict(matches="qname $sites", exec="reject 3"), "reject 5")],
                [(name, 1) for name in names])
            self.assertEqual([r[0] & 15 for r in results], [3] * 7 + [5] * 5)

    def test_large_regexp_host_values(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "hosts.txt"
            path.write_text("".join(
                f"regexp:^name{i:05}[a-z][.]test$ 192.0.{i // 256}.{i % 256}\n"
                for i in range(25000)))
            hosts = dict(type="hosts", tag="h", args=dict(files=[str(path)]))
            plugins = [hosts, sequence("main", "$h", dict(matches="has_resp", exec="accept"), "reject 3")]
            ids = [0, 256, 12499, 12500, 17001, 24999]
            names = [f"name{i:05}z.test" for i in ids] + ["name25000z.test", "name00000.test"]
            results = self.compare(plugins, [(name, 1) for name in names])
            self.assertEqual([r[-1][1] for r in results[:-2]],
                             [bytes([192, 0, i // 256, i % 256]) for i in ids])
            self.assertEqual([r[0] & 15 for r in results[-2:]], [3, 3])
            with path.open("a") as f:
                f.write("regexp:[ 192.0.2.1\n")
            cfg = path.with_suffix(".json")
            cfg.write_text(json.dumps(dict(plugins=[hosts])))
            for binary in (GO, RUST):
                check = subprocess.run([binary, "config", "check", "-c", cfg],
                                       env=ENV, capture_output=True, timeout=10)
                self.assertGreater(check.returncode, 0, binary)
                self.assertNotIn(b"panic", check.stderr.lower(), binary)

    def test_go_regexp_escapes(self):
        plugins = [
            dict(type="domain_set", tag="sites", args=dict(exps=[
                r"regexp:^\Qx+y.test\E$", r"regexp:^\157ct\056test$",
                r"regexp:^[[:digit:]][\d&&][.]test$"])),
            dict(type="hosts", tag="h", args=dict(entries=[
                r"regexp:^\Qx+y.test\E$ 192.0.2.21",
                r"regexp:^oc\164\.test$ 192.0.2.22"])),
            sequence("main", dict(matches="qname $sites", exec="$h"),
                     dict(matches="has_resp", exec="accept"),
                     dict(matches="qname $sites", exec="reject 3"),
                     dict(matches=r"qname regexp:^\Qother.test", exec="reject 4"), "reject 5")]
        results = self.compare(plugins, [(v, 1) for v in
            ["x+y.test", "oct.test", "1&.test", "11.test", "other.test", "xxxy.test"]])
        self.assertEqual([r[-1][1][-1] for r in results[:2]], [21, 22])
        self.assertEqual([r[0] & 15 for r in results[2:]], [3, 3, 4, 5])
        groups = [
            dict(type="hosts", tag="h", args=dict(entries=[
                r"regexp:^(?P<1>cap)(?<1>ture)[.]test$ 192.0.2.23"])),
            sequence("main", "$h", dict(matches="has_resp", exec="accept"),
                     dict(matches=r"qname regexp:^(?ii-m:FOO)(?i-i:bar)[.]test$", exec="reject 3"),
                     dict(matches=r"qname regexp:^x{01}{}y{1,2}?[.]test$", exec="reject 4"),
                     dict(matches=r"qname regexp:^a(?i){2}B[.]test$", exec="reject 1"),
                     dict(matches=r"qname regexp:^a+\Q\E?b[.]test$", exec="reject 2"),
                     "reject 5")]
        results = self.compare(groups, [(v, 1) for v in
            ["capture.test", "foobar.test", "x{01}{}yy.test", "xy.test", "aab.test", "b.test"]])
        self.assertEqual(results[0][-1][1][-1], 23)
        self.assertEqual([r[0] & 15 for r in results], [0, 3, 4, 5, 1, 2])
        env = dict(ENV, MOSDNS_REGEX_WORD="汉x字", MOSDNS_REGEX_DIGIT="٢", MOSDNS_REGEX_SPACE="\v",
                   MOSDNS_REGEX_PUNCT=".0", MOSDNS_REGEX_DASH="-")
        rules = [sequence("main", dict(matches=[
            r"string_exp $MOSDNS_REGEX_WORD regexp \bx\b",
            r"string_exp $MOSDNS_REGEX_DIGIT regexp ^\D$",
            r"string_exp $MOSDNS_REGEX_PUNCT regexp ^[--9]+$",
            r"string_exp $MOSDNS_REGEX_DASH regexp ^[\d--a]$",
            r"string_exp $MOSDNS_REGEX_SPACE regexp ^\S$",
            r"string_exp $MOSDNS_TEST_MODE regexp ^\Qcomp\E\141re$"], exec="reject 3"), "reject 5")]
        for binary in (GO, RUST):
            result = resolve(binary, rules, [("test", 1)], env=env)
            self.assertEqual(result[0][0] & 15, 3, binary)

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "regexp.yaml"
            for pattern in [r"\p{Emoji}", r"\p{IsLatin}", r"\p{sc=Greek}", r"\p{Latn}",
                            r"[a--b]", r"[[:bogus:]]", r"\u0061", r"[a-\d]", r"\1",
                            r"\x{110000}", r"\x{}", r"\x{+1}", r"\x0", r"[\x{dfff}-\x{d800}]",
                            r"[\b]", r"[\A]", r"\ü",
                            "(?x)foo", "(?<a.b>foo)", "x{1001}", "x**", "x{2}+", "(a{501}){2}", r"a{501}\Q\E{2}"]:
                path.write_text(json.dumps(dict(plugins=[dict(
                    type="domain_set", args=dict(exps=["regexp:" + pattern]))])))
                for binary in (GO, RUST):
                    check = subprocess.run([binary, "config", "check", "-c", path],
                                           env=ENV, capture_output=True, timeout=5)
                    self.assertNotEqual(check.returncode, 0, (binary, pattern))

    def test_nested_go_regexps(self):
        def wrap(body, count, left="(", right=")"):
            return left * count + body + right * count

        deep = wrap(r"^deep[.]test$", 998)
        other = wrap(r"^alias[.]test$", 1500, "(?:")
        hosts = dict(type="hosts", tag="h", args=dict(entries=[
            r"regexp:^first[.]test$ 192.0.2.1",
            f"regexp:{deep} 192.0.2.2",
            f"regexp:{other} 192.0.2.3",
            r"regexp:^last[.]test$ 192.0.2.4"]))
        names = ["first.test", "DEEP.test", "alias.test", "last.test", "x.deep.test"]
        results = self.compare([hosts, sequence("main", "$h",
            dict(matches="has_resp", exec="accept"), "reject 3")], [(name, 1) for name in names])
        self.assertEqual([r[-1][1][-1] for r in results[:-1]], [1, 2, 3, 4])
        self.assertEqual(results[-1][0] & 15, 3)

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "depth.json"
            for expr, limit, left, right in [
                ("abc", 999, "(", ")"), ("a|b|bc", 998, "(", ")"),
                ("a|bc|b", 996, "(", ")"), ("a|ab|abc", 995, "(", ")"),
                ("(?i:é|Éb|Ébc)", 995, "(", ")"), ("(?i:σ|Σb|ςbc)", 995, "(", ")"),
                ("[ab]|[ba]c|[ab]cd", 995, "(", ")"),
                ("a{2,2}|a{2,2}b|a{2,2}bc", 995, "(", ")"),
                ("b", 500, "(?:a", "){0}"), ("b", 500, "(?:a", "){1}"),
                ("x", 4727, "(?:a", ")"), ("x", 3342, "(?:", "ab)"),
            ]:
                for count in [limit, limit+1]:
                    rule = "regexp:" + wrap(expr, count, left, right)
                    path.write_text(json.dumps(dict(plugins=[dict(type="domain_set", tag="d",
                                                                 args=dict(exps=[rule]))])))
                    for binary in (GO, RUST):
                        check = subprocess.run([binary, "config", "check", "-c", path],
                                               env=ENV, capture_output=True, timeout=10)
                        self.assertGreaterEqual(check.returncode, 0)
                        self.assertNotIn(b"panic", check.stderr.lower())
                        self.assertEqual(check.returncode == 0, count == limit,
                                         (binary, expr, count, check.stderr[-300:]))

    def test_unicode_regexp_properties(self):
        fields = dict(ENV, SCRIPT="\U00016ea0\U00010940\U00011db0\U0001e6c0",
                      LOWER="\U00016ebb", MARK="\u0345", OTHER="\u0295")
        filters = [
            r"string_exp $SCRIPT regexp ^\p{Beria_Erfe}\p{Sidetic}\p{Tolong-Siki}\p{Tai_Yo}$",
            r"string_exp $LOWER regexp ^(?i:[\p{Uppercase_Letter}])$",
            r"string_exp $MARK regexp (?i)^[^a\p{Cased_Letter}]$",
            r"string_exp $OTHER regexp ^\P{LC}$",
            r"string_exp $OTHER regexp ^\p{^Surrogate}$",
        ]
        for binary in (GO,RUST):
            steps = [dict(matches=filters, exec="reject 3"), "reject 5"]
            answer = resolve(binary, [sequence("main", *steps)], [("local.test",1)],env=fields)
            self.assertEqual(answer[0][0] & 15,3,binary)

    def test_surrogate_unicode_choices(self):
        # Large disjoint sets still permit a deterministic next character.
        # The overlapping controls must not enable the surrogate prefix.
        cases = [
            (r"^\x{d800}a?\p{Greek}$", "�β"),
            (r"^\x{d800}\p{Greek}*a$", "�βa"),
            (r"^\x{d800}\p{Greek}?\p{Han}$", "�汉"),
            (r"^\x{d800}\p{Greek}*\p{Han}$", "�β汉"),
            (r"^\x{d800}\p{Greek}?β$", "�β"),
            (r"^\x{d800}\pL*\p{Greek}$", "�β"),
            (r"^\x{d800}(?:z|b|a)?\p{Greek}$", "�aβ"),
            (r"^\x{d800}(?:z|β|a)?\p{Greek}$", "�β"),
        ]
        # Running out of stored class ranges must not invalidate a
        # prefix when no disjointness decision depends on the class.
        cases.append((r"^\x{d800}"+r"\pL"*210+"$", "�"+"a"*210))
        self.compare_surrogate_cases(cases)

    def test_surrogate_repeated_prefix(self):
        # Extra iterations would read a literal surrogate after Go's
        # UTF-8 prefix. Rewriting the entire quantified atom as a single
        # replacement character would also lose its other instructions.
        units = [(r"\x{d800}a", "�a"), (r"a\x{d800}", "a�"),
                 (r"\x{d800}a\x{dc00}", "�a�"), (r"\x{d800}{2}a", "��a"),
                 (r"\x{d800}(a)", "�a"), (r"\x{d800}(?i:a)", "�A"),
                 (r"\x{d800}a?", "�a"), (r"\x{d800}[ab]", "�b"),
                 (r"\x{d800}�", "��"), (r"(?:\x{d800}a){2}", "�a�a")]
        cases = [("^(?:"+body+")"+quant+end+"$", value*n+end)
                 for body, value in units
                 for quant in ["+", "+?", "{1,2}", "{2,}", "{2,3}", "{2}", "?"]
                 for n in range(4)
                 for end in ["", "a", "z"]]
        cases += [
            (r"^(?:(?:\x{d800}a)+)+$", "�a"),
            (r"^(?:(?:\x{d800}a)+)+$", "�a�a"),
            (r"^(?:a\x{d800}){2,3}?\x{dc00}?$", "a�a�"),
            (r"^\x{d800}(?:\x{dc00}b)+$", "��b"),
            (r"^\x{d800}(?:\x{dc00}b)+$", "��b�b"),
        ]
        self.compare_surrogate_cases(cases)

    def test_surrogate_nested_quantifiers(self):
        # A lazy inner exit and a choice immediately after the enclosing
        # loop may prevent Go from shortcutting the two skip edges.
        cases = [(mode+r"^\x{d800}(?:"+unit+inner+")"+outer+tail+"$", "�"+value+suffix)
                 for mode in ["", "(?U)"]
                 for unit, value in [("a", "a"), ("(?:a?b)", "b"), (r"\x{d800}", "�")]
                 for inner in ["?", "*", "+", "??", "*?", "+?"]
                 for outer in ["?", "*", "+", "??", "*?", "+?"]
                 for tail, suffix in [("", ""), ("c?", "c"), ("a", "a")]]
        cases += [
            (r"^(?:\x{d800}+)+$", "��"),
            (r"^(?:\x{d800}{1,}){1,}$", "�"),
            (r"^\x{d800}(?U:a?){0,1}b?$", "�ab"),
            (r"^\x{d800}(?:a{0,1}){1,}b$", "�aab"),
            (r"^\x{d800}(?:a{0,}){0,}b$", "�aab"),
            (r"^\x{d800}(?:a??)?(b?)$", "�ab"),
            (r"^\x{d800}(?:(?:a??)?|b)c?$", "�ac"),
            (r"^\x{d800}(?:(?:a??)?|b)(c?)$", "�ac"),
            (r"^\x{d800}(?:b(?:a??)?)*$", "�ba"),
            (r"^\x{d800}(?:b((?:a??)?))*$", "�ba"),
            (r"^\x{d800}(?:b(?:a??)?){2}$", "�baba"),
            (r"^\x{d800}(?:b(?:a??)?){2,3}$", "�baba"),
            (r"^\x{d800}(?:(?:a?b)?)+(c?)$", "�bc"),
            (r"^\x{d800}(?:(?:a*)+)+?b?$", "�ab"),
            (r"^\x{d800}(?:(?:a+)*)+$", "�a"),
            (r"^\x{d800}(?:(?:(?:a?b)*)+)+?c$", "�bc"),
            (r"^\x{d800}(?:(?:(?:a?)*)+)+?$", "�aa"),
            (r"^x{991}\x{d800}(?:a?)+$", "x"*991+"�a"),
            (r"^x{992}\x{d800}(?:a?)+$", "x"*992+"�a"),
            (r"^x{990}\x{d800}(?:a??)*$", "x"*990+"�a"),
            (r"^x{991}\x{d800}(?:a??)*$", "x"*991+"�a"),
        ]
        self.compare_surrogate_cases(cases)

    def test_surrogate_shared_prefixes(self):
        # A fixed count contributes its full instruction cost, even when
        # its source span contains only one literal. All source copies of
        # a common surrogate prefix must be rewritten together.
        arms = ["a{2}a|a{2,2}b", "a{2}a|a{2}?b", "a{1}a|ab", "a+a|ab",
                "[ab]a|[ba]b", "[ab]a|[a-b]b", "[ab]a|[ac]b",
                "a(?:b)|ab", "(?:a|ab)|ac", "(?:a|b)a|[ab]b", "a[ab]|aa",
                "(?i:ax|Ay)", "(?i:3x|[3]y)", "(?i:3x|3y)",
                r"\x{d800}a|\x{d800}b", r"\x{d800}a|\x{dc00}b",
                r"\x{d800}|\x{d800}|\x{d800}a"]
        cases = [(r"^\x{d800}(?:"+body+")$", "�"+value)
                 for body in arms
                 for value in ["", "a", "aa", "ba", "ab", "ac", "aaa", "aab",
                               "Ax", "ay", "3x", "�", "�a", "�b"]]
        cases += [
            (r"^x{991}\x{d800}(?:a{2}a|a{2}b)$", "x"*991+"�aab"),
            (r"^x{992}\x{d800}(?:a{2}a|a{2}b)$", "x"*992+"�aab"),
            (r"^\x{d800}(?:a{0})?$", "�"),
            (r"^\x{d800}(?:(?:)*|)$", "�"),
            (r"^\x{d800}(?:(?:a{0})?|a{0})$", "�"),
            (r"^\x{d800}(?:(?i:[ab])x|[AaBb]y)$", "�ax"),
            (r"(?i)^\x{d800}(?:\x{d800}x|[\x{d800}]y)$", "��x"),
            (r"^\x{d800}(?:(?i:a)x|[Aa]y)$", "�ax"),
        ]
        sets = [r"(?:a|\x{d800})", r"(?:a|\x{dc00})", r"(?:b|\x{d800})",
                r"(?:\x{dc00}|b)", r"(?:a|\x{d800}|\x{dc00})"]
        cases += [(r"^\x{d800}(?:"+left+"b|"+right+"c)$", "�"+value)
                  for left in sets for right in sets for value in ["ab", "ac", "bb", "bc"]]
        dots = [".", "(?i:.)", r"[^\n]", r"(?:[^\n])", "(?s:.)",
                r"\p{Any}", r"(?i:\p{Any})"]
        cases += [(r"^\x{d800}(?:"+left+"a|"+right+"b)$", "�"+value)
                  for left in dots for right in dots for value in ["xa", "xb", "\na", "\nb"]]
        cases += [(r"^\x{d800}(?:"+left+a+"|"+right+b+")$", "�"+value)
                  for left in dots for right in dots
                  for a, b in [("a", ""), ("", "a")] for value in ["x", "xa"]]
        # Case-folding the entire Unicode range is expensive in debug
        # builds. Keep startup within the normal five-second limit.
        self.compare_surrogate_cases(cases, batch_size=20)

    def test_surrogate_alternative_paths(self):
        # Check both orders of the empty arm and require disjoint choices
        # after factoring adjacent literals or skipping an optional suffix.
        cases = [(r"^\x{d800}(?:"+arms+")"+quant+end+"$", "�"+unit+end)
                 for arms, unit in [("a|", ""), ("|ab", "ab"), ("|", ""),
                                    ("a|b*", "bb"), ("a+|b?", "a"), ("a?|b?", "a"),
                                    ("aa|ab|b", "ab"), ("aa|b|ab", "ab"),
                                    ("b|a|ab", "ab"), ("ab|a|b", "ab"), ("b|a|a", "a"),
                                    ("a{0}|", ""), ("a{0}|(?:)", ""), ("a|[ab]|", "a"),
                                    ("a{0}|a{0}|b", ""), ("a{0}|b{0}|b", ""),
                                    ("a{0}|a{0}?|b", ""), ("a{0}|a{0,0}|b", "b"),
                                    ("aa|ab?", "a"), ("b|(a)", "a"), (r"\b|a", "a"),
                                    (r"\x{d800}|\x{d800}", "�"),
                                    (r"\x{d800}|\x{dc00}", "�")]
                 for quant in ["", "?", "+", "*", "{2}"]
                 for end in ["", "a", "b", "c"]]
        self.compare_surrogate_cases(cases)

    def test_surrogate_group_repeats(self):
        # Both the decision to enter a group and any trailing optional
        # decisions in its body have to agree with the next character.
        cases = [(r"^\x{d800}(?:"+body+")"+count+tail+"$", "�"+unit*n+suffix)
                 for body, unit in [("(a)", "a"), ("ab", "ab"), ("a(?i:b)", "aB"),
                                    ("a?b", "b"), ("a(b)?", "a"), ("(?:ab|c)", "c"),
                                    ("(?:a|ab)", "a"), ("(a+)", "aa"), ("(a?)", "a")]
                 for count, n in [("?", 0), ("+", 1), ("*", 2), ("{2}", 2),
                                  ("{1,2}", 2), ("{2,}", 3)]
                 for tail, suffix in [("a", "a"), ("b?", "b"), ("z", "z"), ("", "")]]
        cases += [
            (r"^\x{d800}(ab)+", "�ab"),
            (r"^\x{d800}(ab){2}", "�abab"),
            (r"^(ab){2}\x{d800}$", "abab�"),
            (r"^\x{d800}(a?b?){2}$", "�ab"),
            (r"^\x{d800}(ab){248,249}$", "�"+"ab"*248),
            (r"^\x{d800}(ab){247,248}$", "�"+"ab"*247),
        ]
        self.compare_surrogate_cases(cases)

    def test_surrogate_class_duplicates(self):
        high, low = r"\x{d800}", r"\x{dc00}"
        members = [high, high*2, high+"-"+high+high, high*2+"-"+high, high*4,
                   high+low, low+high, high+"-"+low, "^"+high*2, high+"a", "a"+high,
                   high*2+"a", "a"+high*2, high+r"\p{Cs}"]
        cases = [(prefix+"["+item+"]"+end, value)
                 for item in members
                 for prefix, value in [("^", "�"), ("(?i)^", "�"), ("^a", "a�"),
                                       ("^(x)?", "�"), ("^"+high, "��"), ("", "�")]
                 for end in ["$", "?$"]]
        self.compare_surrogate_cases(cases)

    def test_surrogate_regexp_prefix(self):
        # Python strings here contain escaped code points in patterns
        # and actual U+FFFD characters in the values matched by the rule.
        heads = [
            (r"^", ""), (r"\A", ""), (r"(?i)^", ""),
            (r"(?m)^", ""), (r"^(?:x)", "x"), (r"^(x)", "x"),
            (r"^x{2}", "xx"), (r"^x(?i)", "x"), (r"(?i)^x", "x"),
            (r"^x(?-i)", "x"), (r"(?i)^3", "3"), (r"^x{0}", ""),
            (r"^()", ""), (r"^x(?:)", "x"), (r"^[xy]", "x"),
            (r"^�", "�"), (r"^\x{d800}", "�"), (r"^(?:x|y)", "x"),
            (r"^[x]", "x"),
        ]
        middle = [
            (r"\x{d800}", "�"), (r"\x{d800}{2}", "��"), (r"(?:\x{d800})", "�"),
            (r"(\x{d800})", "�"), (r"(?i:\x{d800})", "�"), (r"[\x{d800}]", "�"),
            (r"\x{d800}{1}", "�"), (r"\x{d800}+", "�"), (r"\x{d800}?", "�"),
        ]
        tails = [
            (r"$", ""), (r"", ""), (r"x", "x"),
            (r"x$", "x"), (r"x?$", "x"), (r"x*$", "xx"),
            (r".$", "x"), (r".*$", "x"), (r"(x)$", "x"),
            (r"(?:x|y)$", "x"), (r"(?:x|yy)$", "x"), (r"[xy]$", "x"),
            (r"(?:xx){2}$", "xxxx"), (r"\bx$", "x"), (r"\B", ""),
            (r"\x{fffd}$", "�"), (r"\x{dfff}$", "�"), (r"\x{dfff}?$", ""),
            (r"\x{dfff}?$", "�"), (r"\pL$", "x"), (r"(?:x*)$", "xxx"),
            (r"(x*)$", "xxx"), (r"x{2,4}$", "xxx"), (r"x?", "x"),
            (r"(?:x?y)$", "y"), (r"x{0}$", ""), (r"x{2}$", "xx"),
            (r"(?:)$", ""), (r"a?ab$", "ab"),
        ]
        cases = [(h+m+t, a+b+c) for h, a in heads for m, b in middle for t, c in tails]
        cases += [
            (r"^a(?:)\x{d800}$", "a�"),
            (r"^a(?:(?i))\x{d800}$", "a�"),
            (r"^(?:[a\x{d800}])\x{d800}$", "a�"),
            (r"^(?:\x{d800}[ab]){2}$", "�a�b"),
            (r"^(?:\x{d800}�){2}$", "����"),
            (r"^(?:\x{d800}{2})+$", "�"),
            (r"^(?:\x{d800}{2})+$", "��"),
            (r"^\x{d800}{2,3}$", "��"),
            (r"^\x{d800}{2,3}$", "���"),
            (r"^\x{d800}(?:\x{dfff})?$", "��"),
            (r"^\x{d800}(?:\x{dfff})?$", "�"),
            (r"^\x{d800}+\x{dfff}?$", "�"),
            (r"^\x{d800}+\x{d800}?$", "�"),
            (r"^(?:\x{d800}x){3}$", "�x�x�x"),
            (r"^(?:\x{d800}x){3}$", "�x"),
            (r"^(?:\x{d800}(?i:x)){3}$", "�x�X�x"),
            (r"^\x{d800}x{0}\x{d800}$", "��"),
            (r"^\x{d800}x{0}\x{d800}?$", "�"),
            (r"^(?P<name>z)\x{d800}$", "z�"),
            (r"^[\x{d7ff}-\x{d800}]\x{d800}$", "퟿�"),
            (r"^\x{d800}(?:a|aa)$", "�aa"),
            (r"^\x{d800}[xy]?x$", "�x"),
            (r"^\x{d800}[xy]?z$", "�z"),
            (r"^(?:ab|ab)\x{d800}$", "ab�"),
            (r"^(?:a|a)\x{d800}$", "a�"),
            (r"^\x{d800}(?:a|ab|a)$", "�a"),
            (r"^\x{d800}(?:a|a|ab)$", "�a"),
            (r"^\x{d800}(?:ab|a|a)$", "�a"),
            (r"^x{991}\x{d800}(?:a|aa)$", "x" * 991 + "�a"),
            (r"^x{990}\x{d800}(?:a|aa)$", "x" * 990 + "�a"),
            (r"^x{991}\x{d800}(?:a|a|ab)$", "x" * 991 + "�a"),
            (r"^x{990}\x{d800}(?:a|a|ab)$", "x" * 990 + "�a"),
            (r"^\x{d800}(?:a{1}x|ab)$", "�ax"),
            (r"^(?:[^\x{0}-\x{60}\x{62}-\x{d7ff}\x{e000}-\x{10ffff}])\x{d800}$", "a�"),
            (r"^(?:[^\x{0}-\x{60}\x{62}-\x{10ffff}])\x{d800}$", "a�"),
            (r"^\x{d800}(?:ax|ab)$", "�ax"),
            (r"^\x{d800}(?:a{1}x|a{1}b)$", "�ax"),
            (r"^\x{d800}(?:a{1}?x|a{1}b)$", "�ax"),
            (r"^\x{d800}(?i:3x|[3]b)$", "�3x"),
            (r"^\x{d800}(?i:3{1}x|[3]{1}b)$", "�3x"),
            (r"^\x{d800}(?i:3x|3b)$", "�3x"),
            (r"^\x{d800}(?i:[3]x|[3]b)$", "�3x"),
            (r"^\x{d800}(?:a{1}?x|a{1}?b)$", "�ax"),
        ]
        self.compare_surrogate_cases(cases)

    def compare_surrogate_cases(self, cases, batch_size=150):
        # Limit per-process environment size and keep query names short.
        observed = set()
        for start in range(0, len(cases), batch_size):
            batch = cases[start:start+batch_size]
            env = dict(ENV)
            steps, queries = [], []
            for i, (pattern, value) in enumerate(batch):
                key, host = f"MOSDNS_REGEXP_{i}", f"r{i}.test"
                env[key] = value
                filters = [f"qname full:{host}", f"string_exp ${key} regexp {pattern}"]
                steps.append(dict(matches=filters, exec="reject 3"))
                queries.append((host, 1))
            plugins = [sequence("main", *steps, "reject 5")]
            go, rust = (resolve(b, plugins, queries, env=env) for b in (GO, RUST))
            self.assertEqual(len(go), len(batch))
            self.assertEqual(len(rust), len(batch))
            for case, expected, actual in zip(batch, go, rust):
                observed.add(expected[0] & 15)
                self.assertEqual(actual[0] & 15, expected[0] & 15, case)
        self.assertEqual(observed, {3, 5})

    def test_unicode_regexp_literals(self):
        fields = dict(ENV, LOWER="\U00016ebb", UPPER="\U00016ea0", LAST="\uE000",
                      REPLACEMENT="\uFFFD", DOUBLE="��", PAREN="(�", PAIR="\U00016ebb\U00016ea0")
        filters = [
            "string_exp $LOWER regexp ^(?i:\U00016ea0)$",
            "string_exp $LOWER regexp ^(?i:\\Q\U00016ea0\\E)$",
            r"string_exp $LOWER regexp ^(?i:[\x{16ea0}-\x{16eb0}])$",
            r"string_exp $UPPER regexp ^(?i:\x{16ebb})$",
            r"string_exp $PAIR regexp ^(?i)\x{16ea0}{2}$",
            r"string_exp $LAST regexp ^[\x{d800}-\x{e000}]$",
            r"string_exp $PAREN regexp ^\(\x{d800}$",
            r"string_exp $REPLACEMENT regexp ^\x{d800}$",
            r"string_exp $REPLACEMENT regexp ^[\x{d800}]$",
            r"string_exp $REPLACEMENT regexp ^\x{d800}?[^\x{d800}-\x{dfff}]$",
        ]
        misses = [
            r"string_exp $LOWER regexp ^(?i)[^\x{16ea0}-\x{16eb0}]$",
            r"string_exp $LOWER regexp ^(?i)(?-i:\x{16ea0})$",
            r"string_exp $REPLACEMENT regexp \x{d800}$",
            r"string_exp $REPLACEMENT regexp ^[\x{d800}\x{d801}]$",
            r"string_exp $DOUBLE regexp ^\x{fffd}\x{d800}$",
        ]
        for binary in (GO, RUST):
            steps = [dict(matches=f, exec="reject 1") for f in misses]
            steps += [dict(matches=filters, exec="reject 3"), "reject 5"]
            answer = resolve(binary, [sequence("main", *steps)], [("local.test", 1)], env=fields)
            self.assertEqual(answer[0][0] & 15, 3, binary)

    def test_redirect_text_suffix(self):
        redirect = dict(type="redirect", tag="alias", args=dict(rules=[r"local.test foo\.bar.test"]))
        def exchange(client, addr):
            request = bytes.fromhex("123401000001000000000000056c6f63616c04746573740000010001")
            client.sendto(request, addr)
            answer = client.recv(2048)
            self.assertEqual(answer[3] & 15, 3)
            self.assertEqual(answer[12:len(request)], request[12:])
            # The target still has a single first label on the wire.
            self.assertIn(b"\x07foo.bar", answer[len(request):])
        for extra in ["", " a b c d"]:
            rules = sequence("main", "$alias",
                             dict(matches="qname domain:bar.test" + extra, exec="reject 3"),
                             "reject 5")
            for binary in (GO, RUST):
                resolve(binary, [redirect, rules], [], exchange=exchange)

    def test_text_suffix_boundaries(self):
        cases = [
            ([b"a", b"example", b"test"], 4),
            ([b"a.example", b"test"], 3),
            ([b"b.eXaMpLe", b"TEST"], 3),
            ([b"x", b".example", b"test"], 3),
            ([b"a.example.test"], 5),
            ([b"a", b"example.test"], 5),
            ([b"xexample", b"test"], 5),
            ([b"a.", b"example", b"test"], 3),
            ([bytes([255]), b"example", b"test"], 3),
            ([b"example", b"test."], 5),
        ]
        def exchange(client, addr):
            for i, (labels, expected) in enumerate(cases):
                name = b"".join(bytes([len(label)])+label for label in labels) + bytes(1)
                wire = struct.pack("!6H", i, 256, 1, 0, 0, 0) + name + struct.pack("!HH", 1, 1)
                client.sendto(wire, addr)
                data = client.recv(2048)
                self.assertEqual(data[3] & 15, expected, (labels, binary, action))
                self.assertEqual(data[12:], wire[12:])
        providers = [
            dict(type="domain_set", tag="names", args=dict(exps=["example.test"])),
            dict(type="hosts", tag="h", args=dict(entries=["domain:example.test 192.0.2.2"]))]
        for action in ["qname example.test", "qname $names", "has_resp"]:
            rules = [dict(matches="qname full:a.example.test", exec="reject 4")]
            if action == "has_resp":
                rules.append("$h")
            rules.extend([dict(matches=action, exec="reject 3"), "reject 5"])
            for binary in (GO, RUST):
                resolve(binary, [*providers, sequence("main", *rules)], [], exchange=exchange)

    def test_ip_mapping_and_name_syntax(self):
        results = self.compare([
            dict(type="domain_set", tag="names", args=dict(
                exps=["domain:.example.test", "regexp:^a[ b]c[.]test$"])),
            sequence("main",
                     dict(matches=["client_ip ::/0", "client_ip ::ffff:127.0.0.0/104",
                                   "qname $names"], exec="reject 3"),
                     dict(matches="qname full:*.test", exec="reject 4"), "reject 5"),
        ], [(v, 1) for v in ["abc.test", "x.example.test", "*.test", "x.test"]])
        self.assertEqual([r[0] & 15 for r in results], [3, 3, 4, 5])

    def test_geo_field_validation(self):
        field = geo_field
        code = field(1, b"test")
        ip = field(1, bytes([192, 0, 2, 1]))
        site = b"\x08\x02" + field(2, b"foo.test")
        valid = field(2, site)
        ads = field(1, b"ads")
        extension = b"\x25" + bytes(4)
        dotted, sigma = "İ".encode(), "ΟΣ".encode()
        # Invalid occurrences in a repeated scalar field must still be
        # checked. GeoIP validates the prefix only after reading the rule.
        sites = [
            (site, True), (b"\x08\x04" + site, False),
            (field(2, b"") + site, False),
            (site + field(3, field(1, b"") + ads), False),
            (site + field(3, b""), False),
            (site + field(2, b"other.test"), True),
            (site + field(2, b"\xff"), False),
            (site + extension, True),
            (b"\x08\x01" + field(2, b"["), False),
            (site + b"\x25\x00", False),
        ]
        nets = [
            (ip, True), (field(1, b"XXX") + ip, False),
            (ip + field(1, b"XXX"), False), (ip + b"\x10\x21", False),
            (ip + b"\x10\x21\x10\x18", True), (ip + ip, True),
            (ip + extension, True), (ip + b"\x12\x00", False),
        ]
        cases = [
            ("geosite", valid + field(1, b"") + code, "test", False),
            ("geosite", valid + code, "test", True),
            ("geosite", code + valid + field(1, b""), "test", True),
            ("geosite", field(1, dotted) + valid, "i", True),
            ("geosite", field(1, sigma) + valid, "οσ", True),
            ("geosite", field(1, "a\xa0b".encode()) + valid, "a\xa0b", True),
            ("geosite", code + field(2, site + field(3, field(1, dotted))), "test@i", True),
            ("geosite", code + field(2, site + field(3, field(1, sigma))), "test@οσ", True),
        ]
        for source, rules in [("geosite", sites), ("geoip", nets)]:
            cases.extend((source, code + field(2, rule), "test", ok) for rule, ok in rules)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "rules.dat"
            cfg = Path(folder) / "config.yaml"
            for source, entry, tag, ok in cases:
                path.write_bytes(field(1, entry))
                kind = "ip_set" if source == "geoip" else "domain_set"
                args = {source: [dict(file=str(path), tags=[tag])]}
                cfg.write_text(json.dumps(dict(plugins=[dict(type=kind, tag="g", args=args)]),
                                          ensure_ascii=False))
                for binary in (GO, RUST):
                    result = subprocess.run([binary, "config", "check", "-c", cfg],
                                            env=ENV, timeout=5, capture_output=True)
                    self.assertEqual(result.returncode, 0 if ok else 1,
                                     (binary, entry, tag, result.stdout, result.stderr))

    def test_geo_short_fields(self):
        # Cross both the outer and inner one-byte length boundaries.
        field = geo_field
        group = field(1, b"test")
        rules = []
        for size in (1, 122, 123, 124, 127, 128, 129):
            value = bytes([97]) * size
            rules.append((b"\x08\x02" + field(2, value), True))
        rules.extend([
            (b"\x08\x02" + field(2, b""), False),
            (b"\x08\x02" + field(2, b"..."), False),
            (b"\x08\x02" + field(2, b"\xff"), False),
            (b"\x08\x02\x12\x02x", False),
            (b"\x08\x02\x12\x81\x00x", True),
            (b"\x08\x03" + field(2, b"valid") + b"\x1a\x02x", False),
            (b"\x08\x00" + field(2, b"valid") + field(2, b""), False),
        ])
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "geosite.dat"
            cfg = Path(folder) / "config.yaml"
            src = dict(file=str(path), tags=["test", "test@!ads"])
            sites = dict(type="domain_set", tag="sites", args=dict(geosite=[src]))
            cfg.write_text(json.dumps(dict(plugins=[sites])))
            for rule, ok in rules:
                path.write_bytes(field(1, group + field(2, rule)))
                for binary in (GO, RUST):
                    result = subprocess.run([binary, "config", "check", "-c", cfg],
                                            env=ENV, timeout=5, capture_output=True)
                    self.assertEqual(result.returncode, 0 if ok else 1,
                                     (binary, rule, result.stdout, result.stderr))
            plain = b"\x08\x02" + field(2, b"plain.test")
            tagged = b"\x08\x02" + field(2, b"tagged.test") + field(3, field(1, b"ads"))
            path.write_bytes(field(1, group + field(2, plain) + field(2, tagged)))
            for tags, codes in [(["test@ads"], [5, 3]), (["test@!ads"], [3, 5]),
                                (["test@ads", "test@!ads"], [3, 3])]:
                src["tags"] = tags
                plugins = [sites, sequence("main", dict(matches="qname $sites", exec="reject 3"), "reject 5")]
                answers = self.compare(plugins, [("plain.test", 1), ("tagged.test", 1)])
                self.assertEqual([x[0] & 15 for x in answers], codes)

            # An earlier hit must not mask a malformed later rule,
            # even when that rule lacks the required ads attribute.
            src["tags"] = ["test@ads"]
            cfg.write_text(json.dumps(dict(plugins=[sites])))
            invalid = b"\x08\x02" + field(2, b"\xff")
            path.write_bytes(field(1, group + field(2, tagged) + field(2, invalid)))
            for binary in (GO, RUST):
                result = subprocess.run([binary, "config", "check", "-c", cfg],
                                        env=ENV, timeout=5, capture_output=True)
                self.assertEqual(result.returncode, 1, binary)

    def test_geo_rule_case(self):
        rules = [(0, "xKx"), (2, "İ.test"), (3, "K.test"), (1, "^Kr[.]test$")]
        cases = [("xkx.test", 1), ("sub.i.test", 1), ("k.test", 1), ("kr.test", 1)]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "geosite.dat"
            data = geo_field(1, b"test")
            for kind, value in rules:
                data += geo_field(2, bytes([8, kind]) + geo_field(2, value.encode()))
            expressions = [("keyword", "regexp", "domain", "full")[kind] + ":" + value
                           for kind, value in rules]
            # Exercise the small and large GeoSite matchers in Go.
            for n in (0, 500):
                path.write_bytes(geo_field(1, data + geo_field(2, b"\x08\x02" + geo_field(2, b"other.test")) * n))
                plugins = [
                    dict(type="domain_set", tag="sites", args=dict(geosite=[
                        dict(file=str(path), tags=["test"])])),
                    sequence("main", dict(matches="qname $sites", exec="reject 3"), "reject 5"),
                ]
                self.assertEqual([r[0] & 15 for r in self.compare(plugins, cases)], [3, 3, 3, 5])
            hosts = dict(type="hosts", tag="hosts", args=dict(entries=[
                expr + " 192.0.2.1" for expr in expressions]))
            plugins = [hosts, sequence("main", "$hosts", dict(matches="has_resp",exec="accept"), "reject 5")]
            self.assertEqual([r[0] & 15 for r in self.compare(plugins, cases)], [0, 0, 0, 5])
            plugins = [sequence("main", dict(matches="qname " + " ".join(expressions), exec="reject 3"), "reject 5")]
            self.assertEqual([r[0] & 15 for r in self.compare(plugins, cases)], [3, 3, 3, 5])

    def test_geo_site_reload(self):
        def group(name, prefix=b""):
            rule = prefix + b"\x08\x02" + geo_field(2, name) + geo_field(3, geo_field(1, "ΟΣ".encode()))
            return geo_field(1, geo_field(1, "İ".encode()) + geo_field(2, rule))

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "geosite.dat"
            geo = dict(file=str(path), tags=["i@οσ"])
            plugins = [
                dict(type="domain_set", tag="sites", args=dict(geosite=[geo], manual_reload=True)),
                sequence("main", dict(matches="qname $sites", exec="reject 3"), "reject 5"),
            ]

            def reload_and_check(client, addr):
                def check(name, rcode):
                    request = struct.pack("!6H", 1, 256, 1, 0, 0, 0) + b"\x03www\x03" + name
                    client.sendto(request + b"\x04test\x00\x00\x01\x00\x01", addr)
                    self.assertEqual(client.recv(2048)[3] & 15, rcode)

                check(b"old", 3)
                for data, status in [(group(b"new.test", b"\x08\x04"), 500),
                                     (group(b"new.test"), 204)]:
                    path.write_bytes(data)
                    api = HTTPConnection("127.0.0.1", port, timeout=3)
                    try:
                        api.request("POST", "/plugins/sites/reload")
                        self.assertEqual(api.getresponse().status, status)
                    finally:
                        api.close()
                    check(b"old", 3 if status == 500 else 5)
                    check(b"new", 5 if status == 500 else 3)

            def ready(api_port):
                nonlocal port
                port = api_port

            for binary in (GO, RUST):
                port = None
                path.write_bytes(group(b"old.test"))
                resolve(binary, plugins, [], before=ready, exchange=reload_and_check)

    def test_geo_and_ptr(self):
        field = geo_field

        def site(kind, value, *attrs):
            return field(2, bytes([8, kind]) + field(2, value) +
                         b"".join(field(3, field(1, k)) for k in attrs))

        def cidr(address, prefix):
            return field(2, field(1, address) + bytes([16, prefix]))

        with tempfile.TemporaryDirectory() as folder:
            sites = Path(folder) / "geosite.dat"
            padding = site(3, b"skip.test") * 400
            sites.write_bytes(field(1, field(1, b"other") + padding) +
                              field(1, field(1, b"CN") + padding + site(2, b"cn.test", b"cn") +
                                    site(3, b"omit.test", b"CN", b"ads") +
                                    site(3, b"exact.test", b"cn")) +
                              field(1, field(1, b"unused") + bytes([18, 127])))
            nets = Path(folder) / "geoip.dat"
            nets.write_bytes(field(1, cidr(bytes([192, 0, 2, 0]), 24) +
                                   cidr(socket.inet_pton(socket.AF_INET6, "2001:db8::"), 32) +
                                   field(1, b"TEST")) +
                             field(1, field(1, b"V6") + cidr(bytes(16), 0)))
            results = self.compare([
                dict(type="domain_set", tag="geo", args=dict(geosite=[
                    dict(file=str(sites), tags=["cn@CN@!ads"])])),
                dict(type="ip_set", tag="ip", args=dict(geoip=[dict(file=str(nets), tags=["test"])])),
                dict(type="ip_set", tag="v6", args=dict(geoip=[dict(file=str(nets), tags=["v6"])])),
                sequence("main", dict(matches="client_ip $v6", exec="reject 5"),
                         dict(matches="ptr_ip $ip", exec="reject 4"),
                         dict(matches="qname $geo", exec="black_hole 192.0.2.1 2001:db8::1"),
                         dict(matches="resp_ip $ip", exec="accept"), "reject 3"),
            ], [("sub.cn.test", 1), ("EXACT.test", 28), ("omit.test", 1), ("other.test", 1),
                ("+2.2.0.192.in-addr.arpa", 12), ("2.2.0.192.IN-ADDR.ARPA", 12),
                ("2.2.0.192.in-addr.arpa", 12), ("3.2.0.198.in-addr.arpa", 12),
                (ipaddress.ip_address("2001:db8::1").reverse_pointer, 12)])
            self.assertEqual([r[0] & 15 for r in results], [0, 0, 3, 3, 3, 3, 4, 3, 4])

    def test_go_default_config(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "default.yaml"
            subprocess.run([GO, "config", "gen", path], check=True, env=ENV, timeout=5)
            subprocess.run([RUST, "config", "check", "-c", path], check=True, env=ENV, timeout=5,
                           stdout=subprocess.DEVNULL)

    def quic_certificate(self, folder, name="resolver.test"):
        cert, key = Path(folder) / "cert.pem", Path(folder) / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-subj", f"/CN={name}", "-addext", f"subjectAltName=DNS:{name}",
                        "-addext", "basicConstraints=critical,CA:FALSE",
                        "-days", "1", "-keyout", key, "-out", cert],
                       check=True, capture_output=True)
        return cert, key

    def compare_scalar_options(self, path, config, named):
        # Vary one scalar at a time while retaining valid referenced tags,
        # data files and TLS key pairs. Keep temporary mutations local.
        def fields(prefix, example):
            if isinstance(example, list):
                if example and isinstance(example[0], dict):
                    yield from fields(prefix, example[0])
            elif isinstance(example, dict):
                for key, value in example.items():
                    label = f"{prefix}.{key}"
                    if isinstance(value, (dict, list)):
                        yield from fields(label, value)
                    else:
                        yield label, example, key, value

        def run(binary, command):
            return subprocess.run([binary, *command, "-c", path], env=ENV, cwd=path.parent,
                                  capture_output=True, timeout=5).returncode

        for name, example in [*named.items(), ("api", config["api"]), ("log", config["log"])]:
            for label, parent, key, default in fields(name, example):
                values = [None, "", False, -1, 0, 1, True, "0", "1", "false", "true",
                          "+1", "1_0", "1.1", "08"]
                if sys.maxsize > 2**32 and (key in ("idle_timeout", "lazy_cache_ttl", "dump_interval")
                                             or label == "reverse_lookup.ttl"):
                    values.extend([1 << 32, 9_223_372_037, 18_446_744_074, -18_446_744_073, 1 << 55])
                if type(default) is int:
                    values.extend(["-1", "0x10", 1.25])
                for value in values:
                    with self.subTest(field=label, value=value):
                        parent[key] = value
                        try:
                            path.write_text(json.dumps(config))
                        finally:
                            parent[key] = default
                        go, rust = [run(binary, ("config", "check")) for binary in (GO, RUST)]
                        print(json.dumps(dict(field=label, input=value, go=go, rust=rust, same=go == rust)))
                        self.assertIn(go, (0, 1))
                        self.assertEqual(go, rust)

    def test_enabled_plugin_inventory(self):
        # Compare each registration kind separately. Some packages (mark,
        # sequence, dual_selector) register several independent entry points.
        root = Path(__file__).resolve().parents[2] / "plugin"
        enabled = re.findall(r'_\s+"[^"]+/plugin/([^"]+)"', (root / "enabled_plugins.go").read_text())
        registrations = {"RegNewPersetPluginFunc":set(), "RegNewPluginFunc":set(), "MustRegExecQuickSetup":set(), "MustRegMatchQuickSetup":set()}
        def fields(package, name, *examples):
            source = "\n".join(p.read_text() for p in package.glob("*.go")
                               if not p.name.endswith("_test.go"))
            match = re.search(r"(?ms)^type\s+" + name + r"\s+struct\s*\{(.*?)^\}", source)
            self.assertIsNotNone(match, (package, name))
            tags = re.findall(r'\byaml:"([^",]+)[^"]*"', match.group(1))
            self.assertCountEqual([tag for tag in tags if tag != "-"],
                                  [key for example in examples for key in example], (package, name))
        packages = {}
        for package in enabled:
            files = (root / package).glob("*.go")
            source = "\n".join(p.read_text() for p in files if not p.name.endswith("_test.go"))
            names = re.findall(r'\bPluginType\s*=\s*"([^"]+)"', source)
            found = False
            for kind, keys in registrations.items():
                for token in re.findall(r"\b"+kind+r"\(\s*([^,]+),", source):
                    if token.startswith("typ "):  # function declaration in sequence
                        continue
                    name = names[0] if token == "PluginType" else json.loads(token)
                    self.assertNotIn(name, keys, (package, kind))
                    keys.add(name)
                    if kind == "RegNewPluginFunc":
                        packages[name] = root / package
                    found = True
            self.assertTrue(found, package)
        self.assertTrue(enabled)
        with tempfile.TemporaryDirectory() as folder:
            cert, key = self.quic_certificate(folder)
            network = dict(socks5="", so_mark=0, bind_to_device="", bootstrap="", bootstrap_version=0)
            upstream = dict(tag="primary", addr="127.0.0.1:5300", dial_addr=["127.0.0.1:5300"],
                            idle_timeout=30, max_conns=1, enable_pipeline=False,
                            enable_http3=False, insecure_skip_verify=False, **network)
            health = dict(enabled=False, failure_threshold=3, interval_ms=5000,
                          timeout_ms=2000, domain="test.")
            # One group named CN containing "test" or 192.0.2.0/24.
            sites = Path(folder) / "sites.dat"
            sites.write_bytes(bytes.fromhex("0a0e 0a02434e 1208 0803 120474657374"))
            nets = Path(folder) / "nets.dat"
            nets.write_bytes(bytes.fromhex("0a0e 0a02434e 1208 0a04c0000200 1018"))
            geo = dict(file=str(sites), tags=["CN"])
            fields(root / "data_provider/geodata", "Source", geo)
            rules = dict(files=[], sets=[], auto_reload=False, manual_reload=False, reload_interval=60)
            tls = dict(cert=str(cert), key=str(key), idle_timeout=30)
            named = dict(
                domain_set=dict(exps=["full:test"], geosite=[geo], **rules),
                ip_set=dict(ips=["192.0.2.0/24"], geoip=[dict(geo, file=str(nets))], **rules),
                arbitrary=dict(rules=["test. 60 IN A 192.0.2.1"], files=[]),
                cache=dict(size=1024, lazy_cache_ttl=7200, nxdomain_ttl=60, servfail_ttl=0,
                           dump_file="", dump_interval=600),
                ecs_handler=dict(forward=True, send=True, preset="192.0.2.1", mask4=24, mask6=48),
                forward=dict(upstreams=[upstream], concurrent=1, strategy="round_robin",
                             timeout_ms=2000, retries=1, health_check=health, **network),
                hosts=dict(entries=["test 192.0.2.1"], files=[]),
                rate_limiter=dict(qps=10, burst=20, mask4=32, mask6=48),
                redirect=dict(rules=["test dest.test"], files=[]),
                reverse_lookup=dict(size=1024, ttl=30, handle_ptr=True),
                sequence=[dict(matches=["_true"], exec="reject 3")],
                fallback=dict(primary="child", secondary="child", threshold=30, always_standby=False),
                sleep=dict(duration=1),
                http_server=dict(listen="127.0.0.1:5353", entries=[dict(path="/dns", exec="child")],
                                 src_ip_header="X-Forwarded-For", **tls),
                quic_server=dict(listen="127.0.0.1:5354", entry="child", **tls),
                tcp_server=dict(listen="127.0.0.1:5355", entry="child", **tls),
                udp_server=dict(listen="127.0.0.1:5356", entry="child"))
            for kind, args in named.items():
                # sequence.Args is []RuleArgs. HTTP entries are an anonymous
                # struct, so the enclosing Args source contains both levels.
                if kind == "sequence":
                    fields(packages[kind], "RuleArgs", args[0])
                elif kind == "http_server":
                    fields(packages[kind], "Args", args, args["entries"][0])
                else:
                    fields(packages[kind], "Args", args)
            fields(packages["forward"], "UpstreamConfig", upstream)
            fields(packages["forward"], "HealthCheck", health)
            actions = [
                "accept", "black_hole 192.0.2.1", "cache 1024", "debug_print", "drop_resp",
                "ecs 192.0.2.1", "forward 127.0.0.1:5300", "forward_edns0opt 3 15", "goto child",
                "ipset test,inet,24", "jump child", "mark 4", "metrics_collector incoming",
                "nftset inet,filter,test,ipv4_addr,24", "prefer_ipv4", "prefer_ipv6", "query_summary",
                "query_trace", "reject 3", "return", "sleep 1", "ttl 60"]
            matchers = [
                "_true", "_false", "client_ip 127.0.0.1", "cname full:test", "env MOSDNS_TEST_MODE compare",
                "has_resp", "has_wanted_ans", "mark 4", "ptr_ip 192.0.2.1", "qclass 1",
                "qname full:test", "qtype 1", "random 1", "rcode 0", "resp_ip 192.0.2.1",
                "string_exp server_name eq resolver.test"]
            self.assertEqual({"_sleep_500ms"}, registrations["RegNewPersetPluginFunc"])
            self.assertEqual(set(named), registrations["RegNewPluginFunc"])
            self.assertEqual({s.split()[0] for s in actions}, registrations["MustRegExecQuickSetup"])
            self.assertEqual({s.split()[0] for s in matchers}, registrations["MustRegMatchQuickSetup"])
            if not sys.platform.startswith("linux"):
                # Go provides no-op netfilter stubs, Rust reports unsupported.
                for item in actions.copy():
                    if item.split()[0] not in ("ipset", "nftset"):
                        continue
                    actions.remove(item)
                    path = Path(folder) / "netfilter.json"
                    path.write_text(json.dumps(dict(plugins=[sequence("main", item)])))
                    for binary in (GO, RUST):
                        res = subprocess.run([binary, "config", "check", "-c", path],
                                             capture_output=True, env=ENV, timeout=5)
                        self.assertEqual(res.returncode == 0, binary == GO)
            plugins = [sequence("child", "reject 3")]
            plugins += [dict(tag=f"p{i}", type=key, args=args) for i,(key,args) in enumerate(named.items())]
            plugins.append(sequence("inline", "$_sleep_500ms", *(dict(matches="_false",exec=action) for action in actions),
                                    *(dict(matches=match,exec="return") for match in matchers)))
            path = Path(folder) / "all.json"
            log = dict(level="info", format="json", file="", production=True,
                       rotation=dict(enabled=False, max_size=20, max_backups=3, max_age=7, compress=True),
                       buffer=dict(enabled=False, size=64, flush_interval="1s"),
                       sampling=dict(enabled=False, initial=50, thereafter=100))
            api = dict(http="127.0.0.1:5357", status=False, status_details=False)
            config = dict(plugins=plugins, include=[], log=log, api=api)
            for kind, example in [("Config", config), ("PluginConfig", plugins[0]), ("APIConfig", api)]:
                fields(root.parent / "coremain", kind, example)
            fields(root.parent / "mlog", "LogConfig", log)
            for key in ("rotation", "buffer", "sampling"):
                fields(root.parent / "mlog", key.title() + "Config", log[key])
            path.write_text(json.dumps(config))
            for binary in (GO, RUST):
                proc = subprocess.run([binary,"config","check","-c",path],capture_output=True,env=ENV,timeout=5)
                self.assertEqual(proc.returncode, 0, (binary, proc.stdout[-500:], proc.stderr[-500:]))
                self.assertEqual(proc.stdout, b"configuration OK\n")

            if os.getenv("MOSDNS_TEST_SCALARS") == "1":
                self.compare_scalar_options(path, config, named)

            # Also construct the full registry at runtime. Keep all forward
            # and firewall actions unreachable and all listeners on loopback.
            for args in named.values():
                if isinstance(args, dict) and "listen" in args:
                    args["listen"] = "127.0.0.1:0"
            plugins.append(sequence("main", "black_hole 192.0.2.1"))
            for binary in (GO, RUST):
                # Wait until the API is up, not just the first UDP listener.
                result = resolve(binary, plugins, [("registry.test", 1)], before=lambda port:None)
                self.assertEqual(result[0][-1][-1], bytes([192,0,2,1]))

    def test_probe(self):
        def exchange(stream):
            def read(i):
                data = src.read(int.from_bytes(src.read(2), "big"))
                self.assertGreaterEqual(len(data), 17)
                self.assertEqual(data[2:6], b"\1\0\0\1")
                if i is not None:
                    self.assertEqual(int.from_bytes(data[:2], "big"), i)
                return data
            def reply(data):
                stream.sendall(struct.pack("!H", len(data)) + data[:2] + b"\x81\x80" + data[4:])
            with stream.makefile("rb") as src:
                if mode == "pipeline":
                    first, second = read(0), read(1)
                    self.assertRegex(first[12:], b"^ [0-9a-f]{32}\x03com\0\0\2\0\1$")
                    self.assertEqual(second[12:], b"\0\0\2\0\1")
                    if order == "reversed":
                        reply(second)
                        reply(first)
                    else:
                        reply(first)
                        reply(second if order == "ordered" else first)
                else:
                    for i in ([None] if mode == "idle-timeout" else range(3)):
                        data = read(i)
                        self.assertEqual(data[12:], b"\3www\x0acloudflare\3com\0\0\1\0\1")
                        if mode == "idle-timeout" and order == "bad-first":
                            stream.sendall(b"\0\1?")
                            return
                        reply(data)
                        if mode == "idle-timeout" and order in ("bad-next", "multiple"):
                            # Another complete message must not end the probe.
                            # Keep the connection open after the malformed frame.
                            if order == "multiple":
                                reply(data)
                                stream.sendall(struct.pack("!H", len(data)) + data)
                                with self.assertRaises(subprocess.TimeoutExpired):
                                    proc.wait(timeout=.15)
                            stream.sendall(b"\0\1?")
                            proc.wait(timeout=2)

        with tempfile.TemporaryDirectory() as folder:
            cert, key = Path(folder) / "cert.pem", Path(folder) / "key.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                            "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                            "-addext", "basicConstraints=critical,CA:FALSE",
                            "-days", "1", "-keyout", key, "-out", cert],
                           check=True, capture_output=True)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            for mode, order, expected in [("conn-reuse", "", b"supports RFC 1035"),
                                          ("idle-timeout", "", b"closed by peer"),
                                          ("idle-timeout", "bad-first", b""),
                                          ("idle-timeout", "bad-next", b"closed by peer"),
                                          ("idle-timeout", "multiple", b"closed by peer"),
                                          ("pipeline", "reversed", b"supports RFC7766"),
                                          ("pipeline", "ordered", b"no out-of-order"),
                                          ("pipeline", "duplicate", b"unexpected response ID")]:
                for binary in ((RUST,) if order == "duplicate" else (GO, RUST)):
                    for scheme in ("tcp", "tls"):
                        with self.subTest(binary=binary, scheme=scheme, mode=mode, order=order), socket.socket() as listener:
                            listener.bind(("127.0.0.1", 0))
                            listener.listen()
                            listener.settimeout(3)
                            peer = f"{scheme}://127.0.0.1:{listener.getsockname()[1]}"
                            proc = subprocess.Popen([binary, "probe", mode, peer], stdout=subprocess.PIPE,
                                                    stderr=subprocess.PIPE, env=dict(ENV, SSL_CERT_FILE=str(cert)))
                            try:
                                with listener.accept()[0] as stream:
                                    stream.settimeout(2)
                                    if scheme == "tls":
                                        with ctx.wrap_socket(stream, server_side=True) as tls:
                                            exchange(tls)
                                    else:
                                        exchange(stream)
                                stdout, output = proc.communicate(timeout=3)
                                self.assertEqual(stdout, b"")
                                self.assertEqual(proc.returncode != 0, order in ("duplicate", "bad-first"), output)
                                if order == "bad-first":
                                    self.assertNotIn(b"closed by peer", output)
                                    continue
                                self.assertIn(expected, output)
                                if order == "duplicate":
                                    continue
                                lines = output.splitlines()
                                prefix = rb"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3} \[INFO\] "
                                for line in lines:
                                    self.assertRegex(line, prefix)
                                text = [re.sub(prefix, b"", line) for line in lines]
                                if mode == "conn-reuse":
                                    self.assertEqual(text, [msg for n in range(3) for msg in (
                                        f"sending msg #{n}".encode(), f"recevied response #{n}".encode()
                                    )] + [f"server {peer} supports RFC 1035 connection reuse".encode()])
                                elif mode == "idle-timeout":
                                    self.assertEqual(len(text), 2)
                                    self.assertEqual(text[0], b"testing server idle timeout, awaiting server closing the connection, this may take a while")
                                    self.assertRegex(text[1], rb"^connection closed by peer, it's idle timeout is \d+\.\d{2} sec$")
                                else:
                                    self.assertEqual(len(text), 3)
                                    for n, msg in zip((1, 0) if order == "reversed" else (0, 1), text):
                                        self.assertRegex(msg, f"^#{n} response received, latency: [0-9]+ ms$".encode())
                            finally:
                                if proc.poll() is None:
                                    proc.kill()
                                    proc.communicate()

    def test_udp_retransmit_and_fallback_reuse(self):
        query = struct.pack("!6H", 42, 256, 1, 0, 0, 0) + b"\x04test\0\0\1\0\1"
        answer = b"\x81\x83" + query[4:]
        tc = b"\x83\x80" + query[4:]

        def exercise(client, dest):
            start = time.monotonic()
            client.sendto(query, dest)
            first, peer = udp.recvfrom(2048)
            # Drop two packets and compare the entire retransmissions.
            for tick in (1, 2):
                self.assertEqual(udp.recvfrom(2048), (first, peer))
                self.assertGreater(time.monotonic() - start, tick - .3)
            udp.sendto(first[:2] + tc, peer)
            with listener.accept()[0] as stream, stream.makefile("rb") as reader:
                stream.settimeout(2)
                for i in range(2):
                    if i:
                        # UDP and its TCP fallback have fixed idle timeouts,
                        # even when idle_timeout is set on the UDP upstream.
                        time.sleep(1.15)
                        client.sendto(query, dest)
                        packet, other = udp.recvfrom(2048)
                        self.assertEqual(other, peer)
                        self.assertNotEqual(first[:2], packet[:2])
                        self.assertEqual(first[2:], packet[2:])
                        udp.sendto(packet[:2] + tc, peer)
                    size = int.from_bytes(reader.read(2), "big")
                    self.assertEqual(size, len(first))
                    req = reader.read(size)
                    self.assertEqual(req[2:], first[2:])
                    stream.sendall(struct.pack("!H", len(query)) + req[:2] + answer)
                    self.assertEqual(client.recv(2048), query[:2] + answer)
                self.assertFalse(select.select([udp, listener], [], [], 0)[0])

        def short(client, dest):
            client.sendto(query, dest)
            udp.recvfrom(2048)
            self.assertEqual(client.recv(2048)[3] & 15, 2)
            self.assertFalse(select.select([udp], [], [], 1)[0])

        for binary in (GO, RUST):
            for timeout, check in [(3400, exercise), (250, short)]:
                with self.subTest(binary=binary, timeout=timeout):
                    for attempt in range(32):
                        with socket.socket() as listener, socket.socket(type=socket.SOCK_DGRAM) as udp:
                            listener.bind(("127.0.0.1", 0))
                            try:
                                udp.bind(listener.getsockname())
                            except OSError as error:
                                if error.errno != errno.EADDRINUSE or attempt == 31:
                                    raise
                                continue
                            listener.listen()
                            listener.settimeout(2)
                            udp.settimeout(1.9)
                            up = dict(addr=f"127.0.0.1:{udp.getsockname()[1]}", idle_timeout=1)
                            opts = dict(upstreams=[up], timeout_ms=timeout)
                            plugins = [dict(type="forward", tag="up", args=opts), sequence("main", "$up")]
                            resolve(binary, plugins, [], exchange=check)
                            break

    @unittest.skipUnless(sys.maxsize > 2**32, "64-bit Go int")
    def test_tcp_wrapped_idle_timeout(self):
        packet = struct.pack("!6H", 42, 256, 1, 0, 0, 0) + b"\x04test\0\0\1\0\1"
        answer = b"\x81\x83" + packet[4:]
        length = struct.pack("!H", len(packet))

        def exercise(_client, _dest):
            with socket.create_connection(("127.0.0.1", port), 3) as client:
                client.sendall(length + packet)
                with listener.accept()[0] as upstream, upstream.makefile("rb") as request:
                    upstream.settimeout(3)
                    size = int.from_bytes(request.read(2), "big")
                    self.assertEqual(size, len(packet) + 11)
                    data = request.read(size)
                    self.assertEqual(data[12:-11], packet[12:])
                    start = time.monotonic()
                    upstream.sendall(length + data[:2] + answer)
                    with client.makefile("rb") as response:
                        self.assertEqual(response.read(len(packet)+2), length + packet[:2] + answer)
                        # The two idle durations are about 290 and 710 ms.
                        for stream, minimum in ((response, .20), (request, .60)):
                            self.assertEqual(stream.read(1), b"")
                            self.assertGreater(time.monotonic()-start, minimum)

        for binary in (GO, RUST):
            with self.subTest(binary=binary), socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen()
                listener.settimeout(3)
                with socket.socket() as probe:
                    probe.bind(("127.0.0.1", 0))
                    port = probe.getsockname()[1]
                address = f"tcp://127.0.0.1:{listener.getsockname()[1]}"
                up = dict(addr=address, idle_timeout=-18_446_744_073)
                plugins = [dict(type="forward", tag="up", args=dict(upstreams=[up])),
                           sequence("main", "$up"),
                           dict(type="tcp_server", args=dict(entry="main", idle_timeout=18_446_744_074,
                                                              listen=f"127.0.0.1:{port}"))]
                resolve(binary, plugins, [], exchange=exercise)

    def test_http_partial_request_lines(self):
        from contextlib import ExitStack
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        plugins = [sequence("main", "reject 3"), dict(type="http_server",
                   args=dict(listen=f"127.0.0.1:{port}", idle_timeout=-1,
                             entries=[dict(path="/dns", exec="main")]))]
        request = b"GET /missing HTTP/1.1\r\nHost: localhost\r\n\r\n"
        error = (b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\n"
                 b"Connection: close\r\n\r\n400 Bad Request")

        def check(*_):
            def read_first(reader):
                self.assertTrue(reader.readline().startswith(b"HTTP/1.1 404 "))
                while reader.readline().strip():
                    pass
                self.assertEqual(reader.read(19), b"404 page not found\n")

            with ExitStack() as stack:
                readers = []
                for previous in (b"", request):
                    for part in (b"GET", b"GET ", b"\n"*5, b"GET /dns", b"GET /dns HTTP/1.",
                                 b"GET /bad%zz HTTP/1.1", b"GET /dns?x=%zz HTTP/1.1",
                                 b"GET /dns HTTP/1.1", b"GET /dns HTTP/1.1\r", b"GET /dns HTTP/1.1\r\n"):
                        client = stack.enter_context(socket.create_connection(("127.0.0.1", port), 3))
                        client.sendall(previous + part)
                        reader = stack.enter_context(client.makefile("rb"))
                        if previous:
                            read_first(reader)
                        readers.append((client, reader, previous, part))
                time.sleep(1.25)
                for client, reader, previous, part in readers:
                    if previous and len(part) < 4:
                        # The idle limit is disabled. A three-byte prefix on
                        # reuse must not start the one-second header timer.
                        client.sendall(request[len(part):])
                        read_first(reader)
                    else:
                        silent = part in (b"GET /dns HTTP/1.1", b"GET /dns HTTP/1.1\r\n",
                                          b"GET /dns?x=%zz HTTP/1.1")
                        expected = b"" if silent else error
                        self.assertEqual(reader.read(), expected, (previous, part))

        for binary in (GO, RUST):
            resolve(binary, plugins, [], exchange=check)

    def test_http_server_idle_deadlines(self):
        from contextlib import ExitStack
        packet = struct.pack("!6H", 12, 256, 1, 0, 0, 0) + b"\x04test\0\0\1\0\1"

        timeouts = [(-1, False), (1, True), (0, True), (None, True), (10, False)]
        if sys.maxsize > 2**32:
            timeouts.extend([(1 << 32, False), (9_223_372_037, False), (1 << 55, True),
                             (18_446_744_074, True), (-18_446_744_073, True)])

        def request(conn):
            conn.request("POST", "/dns-query", packet, {"Content-Type": "application/dns-message"})
            reply = conn.getresponse()
            self.assertEqual(reply.status, 200)
            self.assertEqual(reply.read(), packet[:2] + b"\x81\x83" + packet[4:])

        def exercise(_client, _dest):
            with ExitStack() as stack:
                clients = []
                for port in ports:
                    conn = HTTPConnection("127.0.0.1", port, timeout=3)
                    stack.callback(conn.close)
                    request(conn)
                    clients.append((conn, conn.sock))
                # Even with idle expiry disabled, the first request must
                # arrive within the server's one-second read timeout.
                silent = stack.enter_context(socket.create_connection(("127.0.0.1", ports[0]), 3))
                partial = stack.enter_context(socket.create_connection(("127.0.0.1", ports[0]), 3))
                partial.sendall(b"OPTIONS * HTTP/1.1\r\nHost: test\r\n\r\nGET /dns-query HTTP/1.1\r\n")
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = partial.recv(2048)
                    self.assertTrue(chunk)
                    data += chunk
                self.assertTrue(data.startswith(b"HTTP/1.1 200"))
                time.sleep(1.25)
                for sock in (silent, partial):
                    self.assertTrue(select.select([sock], [], [], 0)[0])
                    self.assertEqual(sock.recv(1), b"")
                for i, (conn, original) in enumerate(clients):
                    if timeouts[i][1]:
                        self.assertTrue(select.select([original], [], [], 0)[0])
                        self.assertEqual(original.recv(1), b"")
                    else:
                        request(conn)
                        self.assertIs(conn.sock, original)

        for binary in (GO, RUST):
            with self.subTest(binary=binary), ExitStack() as probes:
                ports = []
                plugins = [sequence("main", "reject 3")]
                for idle, _ in timeouts:
                    sock = probes.enter_context(socket.socket())
                    sock.bind(("127.0.0.1", 0))
                    ports.append(sock.getsockname()[1])
                    args = dict(listen=f"127.0.0.1:{ports[-1]}", idle_timeout=idle,
                                entries=[dict(path="/dns-query", exec="main")])
                    if idle is None:
                        del args["idle_timeout"]
                    plugins.append(dict(type="http_server", args=args))
                probes.close()
                resolve(binary, plugins, [], exchange=exercise)

    def test_doh_idna_authority(self):
        name = "xn--bcher-kva.test"
        def exercise(client, dest):
            q = struct.pack("!6H", 31, 256, 1, 0, 0, 0) + b"\x04test\0\0\1\0\1"
            client.sendto(q, dest)
            with listener.accept()[0] as raw:
                raw.settimeout(3)
                with ctx.wrap_socket(raw, server_side=True) as server, server.makefile("rb") as reader:
                    self.assertEqual(seen, [name])
                    self.assertTrue(reader.readline().startswith(b"GET /dns-query?dns="))
                    headers = []
                    for header in reader:
                        if header == b"\r\n":
                            break
                        headers.append(header.strip().lower())
                    self.assertIn(b"host: xn--bcher-kva.test:444", headers)
                    resp = b"\0\0\x81\x83" + q[4:]
                    server.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n"
                                   + b"Content-Length: %d\r\n\r\n" % len(resp) + resp)
                    self.assertEqual(client.recv(2048), q[:2] + resp[2:])

        def check(port):
            code, _, body = self.status_request(port, "/graph")
            self.assertEqual(code, 200)
            self.assertIn("https://" + display + ":444", json.dumps(json.loads(body), ensure_ascii=False))

        with tempfile.TemporaryDirectory() as folder:
            cert, key = self.quic_certificate(folder, name)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            ctx.set_servername_callback(lambda sock, sni, context: seen.append(sni))
            for binary in (GO, RUST):
                for raw, display in [(name, name), ("bücher.test", "bücher.test"),
                                     ("b%C3%BCcher.test", "bücher.test")]:
                    with self.subTest(binary=binary, raw=raw), socket.socket() as listener:
                        seen = []
                        listener.bind(("127.0.0.1", 0))
                        listener.listen()
                        listener.settimeout(3)
                        up = dict(addr=f"https://{raw}:444/dns-query", dial_addr=f"127.0.0.1:{listener.getsockname()[1]}")
                        plugins = [dict(type="forward", tag="up", args=dict(upstreams=[up])), sequence("main", "$up")]
                        resolve(binary, plugins, [], env=dict(ENV, SSL_CERT_FILE=str(cert)), exchange=exercise,
                                after=check, api_options={"status_details": True})

    def test_doh_upstream_paths(self):
        paths = [
            ("/?dns=old value&x=ok", "/?x=ok&"), ("/?x=a%20b", "/?x=a%20b&"),
            ("/?x=a b", "/?x=a b&"),
            ("", "/"), ("/dns-query", "/dns-query"), ("/a%2Fb%3Fc", "/a%2Fb%3Fc"),
            ("/d q", "/d%20q"), ("/服务", "/%E6%9C%8D%E5%8A%A1"), ("/x<y>", "/x%3Cy%3E"),
            ("/a%2f:b>", "/a/:b%3E"), ("/a!*$'()[]", "/a!*$'()[]"),
            ("/a%3F?x=a%26b&%64ns=old&x=2#part", "/a%3F?x=a%26b&x=2&"),
            ("/a%25b|{}^", "/a%25b%7C%7B%7D%5E"), (r'/a"b\c', "/a%22b%5Cc"),
        ]

        def exercise(client, dest):
            q = struct.pack("!6H", 19, 256, 1, 0, 0, 0) + b"\x04test\0\0\1\0\1"
            client.sendto(q, dest)
            with listener.accept()[0] as raw:
                raw.settimeout(2)
                with ctx.wrap_socket(raw, server_side=True) as server, server.makefile("rb") as reader:
                    line = reader.readline().rstrip()
                    method, target, version = line[:3], line[4:-9], line[-8:]
                    self.assertEqual(line, b"GET " + target + b" HTTP/1.1")
                    self.assertEqual((method, version), (b"GET", b"HTTP/1.1"))
                    for header in reader:
                        if header == b"\r\n":
                            break
                        self.assertNotIn(b"private", header.lower())
                        self.assertFalse(header.lower().startswith(b"authorization:"))
                    self.assertNotIn(b"private", target)
                    prefix, encoded = target.split(b"dns=")
                    # Go can write a literal space into a request target.
                    # Rust preserves its value with a valid HTTP escape.
                    want = expected if "?" in expected else expected + "?"
                    self.assertEqual(prefix, (want if binary == GO else want.replace(" ", "%20")).encode())
                    packet = base64.urlsafe_b64decode(encoded + b"==")
                    self.assertEqual(packet[:2], b"\0\0")
                    self.assertEqual(packet[12:-11], q[12:])
                    resp = b"\0\0\x81\x83" + q[4:]
                    server.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n"
                                   + b"Content-Length: %d\r\n\r\n" % len(resp) + resp)
                    self.assertEqual(client.recv(2048), q[:2] + resp[2:])

        with tempfile.TemporaryDirectory() as folder:
            cert, key = self.quic_certificate(folder)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            for binary in (GO, RUST):
                for path, expected in paths:
                    with self.subTest(binary=binary, path=path), socket.socket() as listener:
                        listener.bind(("127.0.0.1", 0))
                        listener.listen()
                        listener.settimeout(2)
                        info = "private-user:private%40pass@" if path == "/dns-query" else ""
                        up = dict(addr=f"https://{info}resolver.test{path}", dial_addr=f"127.0.0.1:{listener.getsockname()[1]}")
                        plugins = [dict(type="forward", tag="up", args=dict(upstreams=[up])), sequence("main", "$up")]
                        resolve(binary, plugins, [], env=dict(ENV, SSL_CERT_FILE=str(cert)), exchange=exercise)

    def test_upstream_serial_reuse(self):
        def exercise(client, dest):
            query = struct.pack("!6H", 42, 256, 1, 0, 0, 0) + b"\x04test\0\0\1\0\1"
            client.sendto(query, dest)
            seen = set()
            with listener.accept()[0] as raw:
                raw.settimeout(2)
                with ctx.wrap_socket(raw, server_side=True) if scheme == "tls" else raw as stream:
                    with stream.makefile("rb") as src:
                        for i in range(257):
                            if i:
                                client.sendto(query, dest)
                            size = int.from_bytes(src.read(2), "big")
                            self.assertEqual(size, len(query) + 11, (binary, scheme, i + 1))
                            req = src.read(size)
                            self.assertEqual(req[2:-11], query[2:11] + b"\1" + query[12:])
                            self.assertEqual(req[-11:], struct.pack("!BHHIH", 0, 41, 1200, 0, 0))
                            if binary == RUST:
                                self.assertNotIn(req[:2], seen)
                                seen.add(req[:2])
                            answer = b"\x81\x83" + query[4:]
                            stream.sendall(struct.pack("!H", len(query)) + req[:2] + answer)
                            self.assertEqual(client.recv(2048), query[:2] + answer)

        with tempfile.TemporaryDirectory() as folder:
            cert, key = self.quic_certificate(folder)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            for binary in (GO, RUST):
                for scheme in ("tcp", "tls"):
                    with self.subTest(binary=binary, scheme=scheme), socket.socket() as listener:
                        listener.bind(("127.0.0.1", 0))
                        listener.listen()
                        listener.settimeout(2)
                        up = dict(addr=f"{scheme}://resolver.test", dial_addr=f"127.0.0.1:{listener.getsockname()[1]}")
                        plugins = [dict(type="forward", tag="up", args=dict(upstreams=[up])), sequence("main", "$up")]
                        resolve(binary, plugins, [], env=dict(ENV, SSL_CERT_FILE=str(cert)), exchange=exercise)

    def test_bootstrap_tls(self):
        def exercise(client, dest):
            for i in (1, 2):
                client.sendto(struct.pack("!6H", i, 256, 1, 0, 0, 0) +
                              bytes([1, 96+i]) + b"\0\0\1\0\1", dest)
            packet, peer = bootstrap.recvfrom(1500)
            question = b"\x04dial\x04test\0" + struct.pack("!HH", ty, 1)
            self.assertEqual(packet[12:-11], question)
            self.assertEqual(packet[-11:], struct.pack("!BHHIH", 0, 41, 1200, 0, 0))
            ip = socket.inet_pton(family, host)
            alias = b"\x05alias\x04test\0"
            reply = packet[:2] + struct.pack("!5H", 0x8180, 1, 2, 0, 0) + question
            reply += alias + struct.pack("!HHIH", ty, 1, 1, len(ip)) + ip
            reply += b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, len(alias)) + alias
            bootstrap.sendto(reply, peer)
            ids = set()
            for _ in range(2):
                with listener.accept()[0] as stream:
                    stream.settimeout(2)
                    with ctx.wrap_socket(stream, server_side=True) as tls:
                        with tls.makefile("rb") as src:
                            frame = src.read(2)
                            data = src.read(int.from_bytes(frame, "big"))
                            self.assertIn(data[12:14], (b"\x01a", b"\x01b"))
                            tls.sendall(frame + data[:2] + b"\x81\x80" + data[4:])
                resp = client.recv(2048)
                ids.add(int.from_bytes(resp[:2], "big"))
                self.assertEqual(resp[3] & 15, 0)
            self.assertEqual(ids, {1, 2})
            self.assertFalse(select.select([bootstrap], [], [], 0)[0])

        with tempfile.TemporaryDirectory() as folder:
            cert, key = self.quic_certificate(folder)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            for binary in (GO, RUST):
                for family, host, ty in [(socket.AF_INET, "127.0.0.1", 1), (socket.AF_INET6, "::1", 28)]:
                    with self.subTest(binary=binary, host=host), socket.socket(family) as listener, \
                            socket.socket(type=socket.SOCK_DGRAM) as bootstrap:
                        try:
                            listener.bind((host, 0))
                        except OSError:
                            if family == socket.AF_INET6:
                                continue
                            raise
                        listener.listen()
                        listener.settimeout(2)
                        bootstrap.bind(("127.0.0.1", 0))
                        bootstrap.settimeout(2)
                        server = "127.0.0.1:%d" % bootstrap.getsockname()[1]
                        up = dict(addr="tls://resolver.test", dial_addr="dial.test:%d" % listener.getsockname()[1])
                        opts = dict(bootstrap=server, timeout_ms=1500, upstreams=[up])
                        if ty == 28:
                            opts.update(bootstrap="127.0.0.1:1", bootstrap_version=4)
                            up.update(bootstrap=server, bootstrap_version=6)
                        plugins = [dict(type="forward", tag="up", args=opts), sequence("main", "$up")]
                        resolve(binary, plugins, [], env=dict(ENV, SSL_CERT_FILE=str(cert)), exchange=exercise)

    def test_bootstrap_warning(self):
        def invalid(client, dest):
            client.sendto(struct.pack("!6H", 9, 256, 1, 0, 0, 0) + b"\4test\0\0\1\0\1", dest)
            packet, peer = bootstrap.recvfrom(1500)
            bootstrap.sendto(packet + b"private-bad-response", peer)
            self.assertEqual(client.recv(2048)[3] & 15, 2)

        with tempfile.TemporaryDirectory() as folder, socket.socket(type=socket.SOCK_DGRAM) as bootstrap:
            bootstrap.bind(("127.0.0.1", 0))
            bootstrap.settimeout(2)
            plugins = [
                dict(type="forward", tag="up", args=dict(timeout_ms=300,
                    bootstrap="127.0.0.1:%d" % bootstrap.getsockname()[1],
                    upstreams=[dict(addr="https://resolver.test/dns-query?key=private-url")])),
                sequence("main", "$up")]
            log = Path(folder) / "warn.log"
            resolve(RUST, plugins, [], log=log, exchange=invalid)
            warnings = [json.loads(line) for line in log.read_text().splitlines()
                        if "failed to update bootstrap addr" in line]
            self.assertEqual(len(warnings), 1)
            self.assertEqual(warnings[0]["level"], "warn")
            self.assertNotIn("private-", log.read_text())

    def test_upstream_url_ipv6(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            for scheme, h3 in [("udp", False), ("tcp", False), ("tls", False), ("doq", False),
                               ("h3", False), ("https", True), ("https", False)]:
                for host in ["::", "::1", "::01", "::a", "2001:db8::", "2001:db8::a",
                             "::ffff:192.0.2.1", "[::1]", "[::a]", "[::a]:443", "[::1]:",
                             "[::1]:443/d?x=a b", "[::1]?%64ns=old value&x=1"]:
                    addr = scheme + "://" + host
                    up = dict(addr=addr, enable_http3=h3)
                    path.write_text(json.dumps(dict(plugins=[dict(type="forward", tag="up",
                                                                  args=dict(upstreams=[up]))])))
                    with self.subTest(addr=addr, h3=h3):
                        results = [subprocess.run([binary, "config", "check", "-c", path], env=ENV,
                                                  timeout=4, capture_output=True).returncode
                                   for binary in (GO, RUST)]
                        self.assertIn(results[0], (0, 1))
                        self.assertEqual(*results)

    def test_upstream_ipv6_start(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            for addr, valid, starts in [("h3://::1", True, False), ("h3://[::1]", True, True),
                                        ("https://::1", False, False), ("udp://::a", False, False)]:
                for plugin in [sequence("main", "forward " + addr),
                               dict(type="forward", tag="up", args=dict(upstreams=[dict(addr=addr)]))]:
                    path.write_text(json.dumps(dict(plugins=[plugin])))
                    for binary in (GO, RUST):
                        with self.subTest(addr=addr, plugin=plugin["type"], binary=binary):
                            result = subprocess.run([binary, "config", "check", "-c", path],
                                                    capture_output=True, env=ENV, timeout=4)
                            self.assertEqual(result.returncode == 0, valid, result.stderr)
                            with tempfile.TemporaryFile() as output, subprocess.Popen(
                                    [binary, "start", "-c", path], env=ENV,
                                    stdout=output, stderr=subprocess.STDOUT) as proc:
                                try:
                                    if not starts:
                                        self.assertEqual(proc.wait(timeout=4), 1)
                                        continue
                                    until = time.monotonic() + 5
                                    while b"all plugins are loaded" not in os.pread(output.fileno(), 65536, 0):
                                        self.assertIsNone(proc.poll(), os.pread(output.fileno(), 65536, 0))
                                        self.assertLess(time.monotonic(), until)
                                        time.sleep(.01)
                                finally:
                                    if proc.poll() is None:
                                        proc.terminate()
                                        try:
                                            proc.wait(timeout=3)
                                        except subprocess.TimeoutExpired:
                                            proc.kill()
                                            proc.wait(timeout=3)

    def test_upstream_invalid_name_at_connect(self):
        # Go checks URL syntax before loading a plugin. A syntactically
        # valid URL may have a hostname unsuitable for an authenticated
        # connection. Verify that other rules are still usable.
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            for scheme in ["tls", "tls+pipeline", "https", "doq", "quic", "h3"]:
                kind = socket.SOCK_DGRAM if scheme in ("doq", "quic", "h3") else socket.SOCK_STREAM
                with socket.socket(type=kind) as sink:
                    sink.bind(("127.0.0.1", 0))
                    if kind == socket.SOCK_STREAM:
                        sink.listen()
                    upstream = dict(addr=scheme + "://bad..example",
                                    dial_addr=f"127.0.0.1:{sink.getsockname()[1]}")
                    plugins = [dict(type="forward", tag="up",
                                    args=dict(upstreams=[upstream], timeout_ms=200)),
                               sequence("main", dict(matches="qname full:local.test",
                                                     exec="black_hole 192.0.2.4"),
                                        dict(matches="has_resp", exec="accept"), "$up")]
                    path.write_text(json.dumps(dict(plugins=plugins)))
                    for binary in (RUST, GO):
                        with self.subTest(scheme=scheme, binary=binary):
                            r = subprocess.run([binary, "config", "check", "-c", path],
                                               capture_output=True, env=ENV, timeout=4)
                            self.assertEqual(r.returncode, 0, r.stderr)
                            replies = resolve(binary, plugins, [("local.test", 1), ("remote.test", 1)])
                            self.assertEqual(replies[0][-1][-1], socket.inet_aton("192.0.2.4"))
                            self.assertEqual(replies[1][0] & 15, 2)
                            if binary == RUST:
                                self.assertFalse(select.select([sink], [], [], 0)[0])

    def test_upstream_invalid_bootstrap_name(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            for addr, dial in [("https://bad..example", ""), ("tls://resolver.test", "bad..example")]:
                for binary in (GO, RUST):
                    with self.subTest(addr=addr, binary=binary), socket.socket(type=socket.SOCK_DGRAM) as ns:
                        ns.bind(("127.0.0.1", 0))
                        up = dict(addr=addr, bootstrap=f"127.0.0.1:{ns.getsockname()[1]}")
                        if dial:
                            up["dial_addr"] = dial
                        plugins = [dict(type="forward", tag="up", args=dict(upstreams=[up], timeout_ms=200)),
                                   sequence("main", dict(matches="qname full:local.test",
                                                         exec="black_hole 192.0.2.4"),
                                            dict(matches="has_resp", exec="accept"), "$up")]
                        for version in [5, 4]:
                            up["bootstrap_version"] = version
                            path.write_text(json.dumps(dict(plugins=plugins)))
                            p = subprocess.run([binary, "config", "check", "-c", path], env=ENV,
                                               capture_output=True, timeout=4)
                            self.assertEqual(p.returncode == 0, version == 4, p.stderr)
                        replies = resolve(binary, plugins, [("local.test", 1), ("remote.test", 1)])
                        self.assertEqual(replies[0][-1][-1], socket.inet_aton("192.0.2.4"))
                        self.assertEqual(replies[1][0] & 15, 2)
                        if binary == RUST:
                            self.assertFalse(select.select([ns], [], [], 0)[0])

    def test_upstream_userinfo(self):
        # URL userinfo is never an authentication setting for forward.
        # Parse it before host validation, without forwarding or logging it.
        cases = [(scheme + "://private%40name:private%3apass@127.0.0.1", True)
                 for scheme in ("udp", "tcp", "tcp+pipeline", "tls", "tls+pipeline",
                                "https", "doq", "quic", "h3")]
        cases += [(f"udp://{info}@127.0.0.1", ok) for info, ok in (
            ("", True), ("private", True), (":", True), ("user:pass@domain", True),
            ("private-._~!$&'()*+,;=:%40", True), ("private%ff", True),
            ("private%", False), ("private%xy", False), ("pri vate", False),
            ("私", False), ("private[", False), ("private|", False), ("private\\", False))]
        cases += [("user@127.0.0.1", True), ("tcp://private@[::1]:5353", True),
                  ("udp://private@", False), ("udp://private@127.0.0.1:70000", False),
                  ("udp://private@not-an-ip", False), ("udp://private@[127.0.0.1]", False)]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            for addr, ok in cases:
                cfg = dict(plugins=[dict(type="forward", tag="up", args=dict(upstreams=[dict(addr=addr)]))])
                path.write_text(json.dumps(cfg))
                for binary in (GO, RUST):
                    with self.subTest(addr=addr, binary=binary):
                        p = subprocess.run([binary, "config", "check", "-c", path],
                                           capture_output=True, env=ENV, timeout=4)
                        self.assertEqual(p.returncode == 0, ok, p.stderr)
                        if binary == RUST:
                            self.assertNotIn(b"private", p.stdout + p.stderr)

    def test_upstream_null_dial_address(self):
        with tempfile.TemporaryDirectory() as folder:
            for ext in ("yaml", "json"):
                path = Path(folder) / ("config." + ext)
                for value, valid in ((None, True), ([None], True), ([""], True), ([], False),
                                     ([None, None], False), ([None, "127.0.0.1"], False),
                                     (["127.0.0.1", None], False)):
                    up = dict(addr="127.0.0.1:5300", dial_addr=value)
                    path.write_text(json.dumps(dict(plugins=[dict(type="forward", args=dict(upstreams=[up]))])))
                    for binary in (GO, RUST):
                        with self.subTest(binary=binary, ext=ext, value=value):
                            p = subprocess.run([binary, "config", "check", "-c", path],
                                               capture_output=True, env=ENV, timeout=4)
                            self.assertEqual(p.returncode == 0, valid, p.stderr)
        with socket.socket(type=socket.SOCK_DGRAM) as upstream:
            upstream.bind(("127.0.0.1", 0))
            upstream.settimeout(2)
            address = "127.0.0.1:%d" % upstream.getsockname()[1]
            def exchange(client, dest):
                question = b"\x04test\0\0\1\0\1"
                client.sendto(struct.pack("!6H", 42, 256, 1, 0, 0, 0) + question, dest)
                packet, peer = upstream.recvfrom(2048)
                self.assertEqual(packet[12:12+len(question)], question)
                reply = struct.pack("!5H", 0x8183, 1, 0, 0, 0) + question
                upstream.sendto(packet[:2] + reply, peer)
                self.assertEqual(client.recv(2048), struct.pack("!H", 42) + reply)
            for binary in (GO, RUST):
                opts = dict(upstreams=[dict(addr=address, dial_addr=[None])])
                resolve(binary, [dict(type="forward", tag="up", args=opts),
                                 sequence("main", "$up")], [], exchange=exchange)

    def test_upstream_address_parsing(self):
        cases = [dict(addr=v) for v in [
            "udp://[::1%25lo]:5353", "udp://[::1%lo]:5353", "[fe80::1%25lo]:53",
            "[::1%251]", "udp://[::1%25]:53", "udp://[::1]:0", "tcp://127.0.0.1:0",
            "udp://127.0.0.1:", "UDP://127.0.0.1", "udp://127.0.0.1/",
            "tcp://127.0.0.1/a?foo=q", "tcp://127.0.0.1#info", "tls://DNS.TEST/",
            "DoQ://dns.test:8853", "HTTPS://resolver.test/dns-query?x=1#bla",
            "https://resolver.test/dns-query?x=1#bla", "h3://dns.test/", "H3://dns.test/",
            "udp://[127.0.0.1]:53", "UDP://[::1]:123/path", "udp://127.0.0.1:65536",
            "udp://127.0.0.1:+123", "udp://127.0.0.1:-3", "udp://[fe80::1%25ETH]:5400",
            "udp://[fe80::1%25badzone]:5400", "udp://127.0.0.1/%zz", "udp://::1", "tcp://::1",
            "udp://[::1]", "tcp://[::1]:", "udp://[::1%25lo]",
        ]]
        cases.extend(dict(addr=f"udp://one{ch}two:53", dial_addr="127.0.0.1:5300")
                     for ch in "~!$&'()*+,;=^|%{}")
        cases.extend(dict(addr="udp://resolver.test:5353", dial_addr=v) for v in [
            "127.0.0.1:0", "[::1%lo]:5353", "[::1%lo]", "::1%lo", "::1%lo,127.0.0.1",
            "[::1%lo]:0,127.0.0.1", "[::1%lo],127.0.0.1", ["[::1%lo]:53", "[::1%lo]:53"],
            ["[::1%lo]", "[::1%lo]"], ["127.0.0.1", "[::1%foo]"],
            ["127.0.0.1:0", "127.0.0.1:53"], " [::1] ", "[127.0.0.1]", "127.0.0.1:", "127.0.0.1:+2",
        ])
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            for up in cases:
                cfg = dict(plugins=[dict(type="forward", tag="up", args=dict(upstreams=[up]))])
                path.write_text(json.dumps(cfg))
                with self.subTest(up=up):
                    codes = [subprocess.run([binary, "config", "check", "-c", path],
                                             capture_output=True, env=ENV, timeout=3).returncode
                             for binary in (GO, RUST)]
                    self.assertEqual(codes[0], codes[1])

    @unittest.skipUnless(sys.platform == "linux" and socket.has_ipv6, "Linux IPv6 zone")
    def test_scoped_upstream_exchange(self):
        q = bytes.fromhex("04746573740000010001")
        def send(client, addr, i):
            client.sendto(struct.pack("!6H", i, 256, 1, 0, 0, 0) + q, addr)
        def reply(packet):
            self.assertEqual(packet[12:12+len(q)], q)
            return packet[:2] + struct.pack("!5H", 0x8183, 1, 0, 0, 0) + q
        def check(client, i):
            self.assertEqual(client.recv(512), struct.pack("!6H", i, 0x8183, 1, 0, 0, 0) + q)
        def run(up, exchange):
            plugins = [dict(type="forward", tag="up", args=dict(upstreams=[up])),
                       sequence("main", "$up")]
            for binary in (GO, RUST):
                def status(port):
                    for api in ("/upstreams", "/graph"):
                        code, _, data = self.status_request(port, api)
                        self.assertEqual(code, 200)
                        for hidden in (b"private", b"%lo", b"%25lo"):
                            self.assertNotIn(hidden, data)
                        if "resolver.test" in up["addr"]:
                            self.assertIn(b"udp://resolver.test", data)
                with self.subTest(up=up, binary=binary):
                    resolve(binary, plugins, [], exchange=exchange, after=status,
                            api_options=dict(status=True, status_details=True))
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as v6, socket.socket(type=socket.SOCK_DGRAM) as v4:
            v6.bind(("::1", 0))
            v4.bind(("127.0.0.1", 0))
            for sock in (v6, v4):
                sock.settimeout(2)
            port = v6.getsockname()[1]
            def datagrams(*peers):
                def exchange(client, addr):
                    for i, sock in enumerate(peers, 1):
                        send(client, addr, i)
                        packet, peer = sock.recvfrom(512)
                        sock.sendto(reply(packet), peer)
                        check(client, i)
                return exchange
            run(dict(addr=f"UDP://[::1%25lo]:{port}/private?private#private"), datagrams(v6))
            run(dict(addr="UDP://resolver.test/private", dial_addr=f"[::1%lo]:{port}"), datagrams(v6))
            run(dict(addr="+1", dial_addr=f"[::1%lo]:{port}"), datagrams(v6))
            run(dict(addr=f"UDP://resolver.test:{port}",
                     dial_addr=["[::1%lo]", f"[::1%lo]:{port}", f"127.0.0.1:{v4.getsockname()[1]}"]),
                datagrams(v6, v4, v6))
        with socket.socket(socket.AF_INET6) as listener:
            listener.bind(("::1", 0))
            listener.settimeout(2)
            listener.listen()
            def stream(client, addr):
                send(client, addr, 1)
                with listener.accept()[0] as conn, conn.makefile("rb") as reader:
                    conn.settimeout(2)
                    n = int.from_bytes(reader.read(2), "big")
                    data = reply(reader.read(n))
                    conn.sendall(struct.pack("!H", len(data)) + data)
                    check(client, 1)
            run(dict(addr=f"TcP+Pipeline://[::1%25lo]:{listener.getsockname()[1]}/private"), stream)
            run(dict(addr="tcp://a+b", dial_addr=f"[::1%lo]:{listener.getsockname()[1]}"), stream)

    def test_bootstrap_check(self):
        for valid, options in [
            (False, dict(bootstrap="dns.test")),
            (False, dict(bootstrap="::1", bootstrap_version=5)),
            (True, dict(bootstrap="::1", bootstrap_version=6)),
            (True, dict(bootstrap="fe80::1%lo")),
            (True, dict(bootstrap="[fe80::1%lo]:53")),
            (True, dict(bootstrap="::1", bootstrap_version=5, dial_addr="127.0.0.1")),
            (True, dict(bootstrap="127.0.0.1", bootstrap_version=5, socks5="127.0.0.1:1080")),
        ]:
            up = dict(addr="tls://resolver.test", **options)
            cfg = dict(plugins=[dict(type="forward", tag="up", args=dict(upstreams=[up]))])
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "config.json"
                path.write_text(json.dumps(cfg))
                for binary in (GO, RUST):
                    proc = subprocess.run([binary, "config", "check", "-c", path],
                                          capture_output=True, env=ENV, timeout=3)
                    self.assertEqual(proc.returncode == 0, valid, (binary, up, proc.stderr))

    def test_socks5_connect(self):
        def receive(s, n):
            data = b""
            while len(data) < n:
                chunk = s.recv(n - len(data))
                self.assertTrue(chunk)
                data += chunk
            return data

        def exercise(sock, dest):
            wire = struct.pack("!6H", 123, 256, 1, 0, 0, 0) + b"\x04test\0\0\1\0\1"
            sock.sendto(wire, dest)
            with listener.accept()[0] as conn:
                conn.settimeout(1)
                self.assertEqual(receive(conn, 3), b"\5\1\0")
                conn.sendall(b"\5\0")
                expected = b"\5\1\0" + target + struct.pack("!H", port or 53)
                self.assertEqual(receive(conn, len(expected)), expected)
                if reject:
                    conn.sendall(b"\5\5\0\1" + bytes(6))
                else:
                    conn.sendall(b"\5\0\0\3\3foo\0\0")
                    data = receive(conn, int.from_bytes(receive(conn, 2), "big"))
                    self.assertEqual(data[12:22], wire[12:])
                    conn.sendall(struct.pack("!H", len(data)) + data[:2] + b"\x81\x80" + data[4:])
                reply = sock.recv(2048)
                self.assertEqual(reply[:2], wire[:2])
                self.assertEqual(reply[3] & 15, 2 if reject else 0)

        cases = [
            ("resolver.test", b"\3\rresolver.test", False, False, 5300),
            ("resolver.test", b"\3\rresolver.test", False, False, 0),
            ("[::ffff:192.0.2.1]", b"\1\xc0\0\2\1", False, False, 5300),
            ("[::1]", b"\4" + bytes(15) + b"\1", True, False, 5300),
            ("127.0.0.1", b"\1\x7f\0\0\1", False, True, 5300),
        ]
        for binary in (GO, RUST):
            for host, target, pipeline, reject, port in cases:
                with self.subTest(binary=binary, host=host, port=port), socket.socket() as listener:
                    listener.bind(("127.0.0.1", 0))
                    listener.listen()
                    listener.settimeout(2)
                    proxy = "127.0.0.1:%d" % listener.getsockname()[1]
                    upstream = dict(addr=f"tcp://{host}:{port}", enable_pipeline=pipeline)
                    opts = dict(socks5=proxy, so_mark=0)
                    if pipeline:
                        upstream.update(socks5=proxy)
                        opts["socks5"] = "127.0.0.1:1"
                    plugins = [dict(type="forward", tag="up",
                                    args=dict(upstreams=[upstream], timeout_ms=1000, **opts)),
                               sequence("main", "$up")]
                    resolve(binary, plugins, [], exchange=exercise)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux socket controls")
    def test_bind_to_device(self):
        # An invalid interface must fail before a datagram is sent.
        with socket.socket(type=socket.SOCK_DGRAM) as peer:
            peer.bind(("127.0.0.1", 0))
            plugins = [dict(type="forward", tag="up", args=dict(
                timeout_ms=300, bind_to_device="nonexistent0",
                upstreams=[dict(addr="127.0.0.1:%d" % peer.getsockname()[1])])),
                sequence("main", "$up")]
            self.assertEqual(self.compare(plugins)[0][0] & 15, 2)
            self.assertFalse(select.select([peer], [], [], 0)[0])

    def test_doq_interop(self):
        with tempfile.TemporaryDirectory() as folder:
            cert, key = self.quic_certificate(folder)
            env = dict(ENV, SSL_CERT_FILE=str(cert), MOSDNS_WORKERS="2")
            for server, client, scheme in [(GO, RUST, "quic"), (RUST, GO, "doq"), (RUST, RUST, "doq")]:
                with self.subTest(server=server, client=client, scheme=scheme):
                    with socket.socket(type=socket.SOCK_DGRAM) as probe:
                        probe.bind(("127.0.0.1", 0))
                        dial = f"127.0.0.1:{probe.getsockname()[1]}"
                    hostname="ReSolver.Test" if client==GO else "resolver.test"
                    service = [
                        sequence("main", dict(matches=[f"string_exp server_name eq {hostname}",
                                                       "client_ip 127.0.0.1"], exec="black_hole 192.0.2.7 2001:db8::7")),
                        dict(type="quic_server", args=dict(listen=dial, entry="main",
                             cert=str(cert), key=str(key), idle_timeout=10))]
                    def exercise(*_):
                        def through(host):
                            return [
                                dict(type="forward", tag="up", args=dict(timeout_ms=1000,
                                     upstreams=[dict(addr=f"{scheme}://{host}", tag="test", dial_addr=dial)])),
                                sequence("main", "$up")]
                        def many(sock, dest):
                            seen = set()
                            for i in range(1, 25):
                                question = bytes([1, 96+i]) + b"\x04test\0\0\x01\0\x01"
                                sock.sendto(struct.pack("!6H", i, 256, 1, 0, 0, 0) + question, dest)
                            for _ in range(24):
                                wire = sock.recv(4096)
                                qid = int.from_bytes(wire[:2], "big")
                                self.assertEqual(wire[13], 96+qid)
                                self.assertEqual(wire[-4:], bytes([192, 0, 2, 7]))
                                seen.add(qid)
                            self.assertEqual(len(seen), 24)
                        result = resolve(client, through(hostname), [("test", 1), ("dns.test", 28)],
                                         env=env, exchange=many)
                        self.assertEqual(result[0][-1][-1], bytes([192, 0, 2, 7]))
                        self.assertEqual(result[1][-1][-1], ipaddress.IPv6Address("2001:db8::7").packed)
                        if client == RUST:
                            result = resolve(client, through("wrong.test"), [("test", 1)], env=env)
                            self.assertEqual(result[0][0] & 15, 2)
                    resolve(server, service, [], env=env, exchange=exercise)

    def test_doq_stream_credit_and_stop(self):
        with tempfile.TemporaryDirectory() as folder:
            cert, key = self.quic_certificate(folder)
            env = dict(ENV, SSL_CERT_FILE=str(cert))
            exe = str(Path(folder) / "doq")
            src = Path(__file__).resolve().parent / "testdata" / "quic.go"
            subprocess.run(["go", "build", "-o", exe, src], cwd=src.parent, env=dict(env, CGO_ENABLED="0"),
                           check=True, timeout=120)
            server = subprocess.Popen([exe, cert, key, "doq"], stdout=subprocess.PIPE, env=env)
            try:
                def read():
                    self.assertTrue(select.select([server.stdout], [], [], 4)[0])
                    return server.stdout.readline().decode().strip()
                dial = read()
                plugins = [
                    dict(type="forward", tag="up", args=dict(timeout_ms=800, upstreams=[
                         dict(addr="doq://resolver.test", dial_addr=dial)])),
                    sequence("main", "$up")]
                def exercise(sock, dest):
                    def send(i, name):
                        question = bytes([len(name)]) + name + bytes.fromhex("0000010001")
                        sock.sendto(struct.pack("!6H", i, 256, 1, 0, 0, 0) + question, dest)
                    def recv():
                        data = sock.recv(2048)
                        return int.from_bytes(data[:2], "big"), data[3] & 15
                    send(1, b"slow")
                    self.assertEqual(read(), "slow")
                    send(2, b"quick")
                    self.assertEqual(recv(), (2, 0))
                    self.assertEqual(recv(), (1, 2))
                    self.assertEqual(read(), "slow. 3")
                    send(3, b"bad")
                    self.assertEqual(recv(), (3, 2))
                    self.assertEqual(read(), "bad. 2")
                    # Only reset an already reused stream. The peer can
                    # legitimately receive a fresh connection until the
                    # MAX_STREAMS update arrives.
                    for i in range(4, 10):
                        send(i, b"reset")
                        self.assertEqual(recv(), (i, 0))
                        event = read()
                        if event == "retired":
                            break
                        self.assertEqual(event, "new")
                    else:
                        self.fail("no reused connection retired")
                resolve(RUST, plugins, [], env=env, exchange=exercise)
                # Drop a saturated old session in the middle of the next
                # handshake. Only the query already sent there should fail.
                def replace(sock, dest):
                    for i, label in enumerate([b"hold", b"wake"]):
                        packet = struct.pack("!6H", i, 256, 1, 0, 0, 0)
                        sock.sendto(packet + bytes([4]) + label + bytes.fromhex("0000010001"), dest)
                        if i == 0:
                            self.assertEqual(read(), "hold")
                    replies = [sock.recv(2048) for _ in range(2)]
                    self.assertEqual({v[1]: v[3] & 15 for v in replies}, {0: 2, 1: 0})
                resolve(RUST, plugins, [], env=env, exchange=replace)
            finally:
                server.terminate()
                server.wait(timeout=5)
                server.stdout.close()

    def test_h3_upstream(self):
        with tempfile.TemporaryDirectory() as folder:
            cert, key = self.quic_certificate(folder)
            env = dict(ENV, SSL_CERT_FILE=str(cert))
            exe = str(Path(folder) / "h3")
            src = Path(__file__).resolve().parent / "testdata" / "quic.go"
            subprocess.run(["go", "build", "-o", exe, src], cwd=src.parent, env=dict(env, CGO_ENABLED="0"),
                           check=True, timeout=120)
            server = subprocess.Popen([exe, cert, key], stdout=subprocess.PIPE, env=env)
            try:
                self.assertTrue(select.select([server.stdout], [], [], 5)[0])
                dial = server.stdout.readline().decode().strip()
                self.assertTrue(dial.startswith("127.0.0.1:"))
                for scheme in ["h3", "https"]:
                    with self.subTest(scheme=scheme):
                        address = scheme + "://resolver.test/dns-query?extra=yes&dns=old"
                        plugins = [
                            dict(type="forward", tag="up", args=dict(timeout_ms=1400, upstreams=[
                                 dict(addr=address, dial_addr=dial, enable_http3=scheme=="https")])),
                            sequence("main", "$up")]
                        result = resolve(RUST, plugins, [("test", 1), ("fail.test", 1), ("retire.test", 1), ("second", 1)], env=env)
                        self.assertEqual(result[0][-1][-1], bytes([192, 0, 2, 40]))
                        self.assertEqual(result[1][0] & 15, 2)
                        self.assertEqual(result[2][-1][-1], bytes([192, 0, 2, 40]))
                        self.assertEqual(result[3][-1][-1], bytes([192, 0, 2, 40]))
                for binary in (GO, RUST):
                    with self.subTest(binary=binary, path="escaped"):
                        up = dict(addr="h3://resolver.test/服务 dns?extra=yes", dial_addr=dial)
                        plugins = [dict(type="forward", tag="up", args=dict(upstreams=[up])), sequence("main", "$up")]
                        result = resolve(binary, plugins, [("path.test", 1)], env=env)
                        self.assertEqual(result[0][-1][-1], bytes([192, 0, 2, 40]))
                # A slow initial lookup must not consume the QUIC handshake budget.
                with socket.socket(type=socket.SOCK_DGRAM) as bootstrap:
                    bootstrap.bind(("127.0.0.1", 0))
                    bootstrap.settimeout(2)
                    def delayed(client, dest):
                        client.settimeout(5)
                        client.sendto(struct.pack("!6H", 7, 256, 1, 0, 0, 0) + b"\4test\0\0\1\0\1", dest)
                        packet, peer = bootstrap.recvfrom(1500)
                        for _ in range(3):
                            self.assertEqual(bootstrap.recvfrom(1500), (packet, peer))
                        time.sleep(.08)
                        reply = packet[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + packet[12:-11]
                        bootstrap.sendto(reply + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + b"\x7f\0\0\1", peer)
                        data = client.recv(2048)
                        self.assertEqual(data[:2], b"\0\7")
                        self.assertIn(bytes([192, 0, 2, 40]), data)
                    plugins = [
                        dict(type="forward", tag="up", args=dict(timeout_ms=4900,
                            bootstrap="127.0.0.1:%d" % bootstrap.getsockname()[1],
                            upstreams=[dict(addr="h3://resolver.test/dns-query?extra=yes",
                                            dial_addr="alias.test:" + dial.split(":")[1])])),
                        sequence("main", "$up")]
                    resolve(RUST, plugins, [], env=env, exchange=delayed)
            finally:
                server.terminate()
                server.wait(timeout=5)
                server.stdout.close()

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux abstract Unix sockets")
    def test_abstract_sockets(self):
        def check(_, __):
            wire = struct.pack("!6H", 13, 256, 1, 0, 0, 0) + b"\4test\0\0\1\0\1"
            for transport in ("tcp", "http"):
                with socket.socket(socket.AF_UNIX) as sock:
                    sock.settimeout(2)
                    sock.connect("\0" + name + transport)
                    with ctx.wrap_socket(sock, server_hostname="resolver.test") as stream:
                        if transport == "tcp":
                            stream.sendall(struct.pack("!H", len(wire)) + wire)
                            with stream.makefile("rb") as src:
                                reply = src.read(int.from_bytes(src.read(2), "big"))
                            self.assertEqual(reply[:2], wire[:2])
                            self.assertEqual(reply[-4:], bytes([192, 0, 2, 2]))
                        else:
                            connection = HTTPConnection("resolver.test", timeout=2)
                            connection.sock = stream
                            try:
                                headers = {"Content-Type": "application/dns-message"}
                                for last in [2, 3]:
                                    if last == 3:
                                        headers["X-Real-IP"] = "192.0.2.9"
                                    connection.request("POST", "/dns-query", wire, headers)
                                    response = connection.getresponse()
                                    self.assertEqual(response.status, 200)
                                    self.assertEqual(response.read()[-4:], bytes([192, 0, 2, last]))
                            finally:
                                connection.close()

        with tempfile.TemporaryDirectory() as folder:
            cert, key = self.quic_certificate(folder)
            ctx = ssl.create_default_context(cafile=str(cert))
            tls = dict(cert=str(cert), key=str(key))
            name = "mosdns-" + os.urandom(8).hex()
            plugins = [
                sequence("main", dict(matches="client_ip 192.0.2.9", exec="black_hole 192.0.2.3"),
                         dict(matches="has_resp", exec="accept"),
                         dict(matches="client_ip 0.0.0.0/0 ::/0", exec="reject 3"),
                         dict(matches="string_exp server_name eq resolver.test", exec="black_hole 192.0.2.2")),
                dict(type="tcp_server", args=dict(listen="@"+name+"tcp", entry="main", **tls)),
                dict(type="http_server", args=dict(listen="@"+name+"http", src_ip_header="X-Real-IP",
                     entries=[dict(path="/dns-query", exec="main")], **tls))]
            # Go requests SO_REUSEPORT even for AF_UNIX. Where the kernel
            # rejects that option, compare config check and exercise Rust.
            path = Path(folder) / "config.json"
            path.write_text(json.dumps(dict(plugins=plugins)))
            with socket.socket(socket.AF_UNIX) as probe:
                try:
                    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                    reuse = True
                except OSError as e:
                    self.assertEqual(e.errno, errno.EOPNOTSUPP)
                    reuse = False
            for binary in (GO, RUST):
                with self.subTest(binary=binary):
                    proc = subprocess.run([binary, "config", "check", "-c", path],
                                          capture_output=True, env=ENV, timeout=3)
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    if binary == RUST or reuse:
                        resolve(binary, plugins, [], env=dict(ENV, MOSDNS_WORKERS="2"), exchange=check)

    @unittest.skipUnless(WORKER_TRACE, "Linux worker trace")
    def test_native_worker_trace(self):
        ports = []
        def check(client, addr):
            port = ports[0]
            def get(path, status, headers=None):
                conn = HTTPConnection("127.0.0.1", port, timeout=3)
                try:
                    conn.request("GET", path, headers=headers or {})
                    r = conn.getresponse()
                    self.assertEqual(r.status, status)
                    return r.read()
                finally:
                    conn.close()
            path = "/debug/pprof/trace"
            get(path, 403, {"Host": "other.test"})
            root = get("/debug/pprof/", 200)
            self.assertIn(path.encode(), root)
            self.assertEqual(get("/debug/pprof/cmdline", 200).split(b"\0")[0], os.fsencode(RUST))
            if not GNU_PROFILER:
                for kind in ("profile", "heap", "allocs", "symbol", "goroutine", "threadcreate"):
                    endpoint = "/debug/pprof/" + kind
                    self.assertNotIn(endpoint.encode(), root)
                    get(endpoint, 404)
            for invalid in ("nan", "0", "-1", "60.1"):
                get(path + "?seconds=" + invalid, 400)
            get(path + "?format=unknown", 400)
            self.assertTrue(get(path + "?format=go&seconds=.01", 200).startswith(b"go 1.22 trace\0\0\0"))
            self.assertIn(b"format=chrome", root)
            wire = bytes.fromhex("12340100000100000000000001610000010001")
            c = HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                c.request("GET", path + "?seconds=0.3")
                for _ in range(15):
                    client.sendto(wire, addr)
                    self.assertEqual(client.recv(512)[3] & 15, 3)
                    time.sleep(.01)
                r = c.getresponse()
                self.assertEqual(r.status, 200)
                self.assertEqual(r.getheader("Content-Type"), "application/octet-stream")
                self.assertEqual(r.getheader("Content-Disposition"), 'attachment; filename="trace"')
                self.assertEqual(r.getheader("Cache-Control"), "no-store")
                with tempfile.TemporaryDirectory() as folder:
                    trace = Path(folder) / "trace"
                    trace.write_bytes(r.read())
                    parsed = subprocess.check_output(["go", "tool", "trace", "-d=parsed", trace],
                                                     text=True, timeout=120)
            finally:
                c.close()
            self.assertIn('Label="MosDNS Tokio sampler"', parsed)
            self.assertEqual(parsed.count(" TaskEnd "), 2)
            self.assertIn('Reason="sampling interval"', parsed)
            busy = 0
            for worker in (0, 1):
                task = worker + 1
                self.assertRegex(parsed, rf'TaskBegin .* ID={task} .* Type="Tokio worker {worker}"')
                pattern = (rf'Log Time=(\d+) Task={task} Category="tokio" Message="alive_tasks=(\d+) '
                           r'global_queue_depth=(\d+) busy_us=(\d+) parks=(\d+)"')
                rows = [tuple(map(int, fields)) for fields in re.findall(pattern, parsed)]
                self.assertGreaterEqual(len(rows), 2)
                self.assertGreaterEqual(rows[-1][0], 300_000_000)
                for column in (0, 3, 4):
                    values = [row[column] for row in rows]
                    self.assertEqual(values, sorted(values))
                busy += rows[-1][3] - rows[0][3]
            self.assertGreater(busy, 0)
            c = HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                c.request("GET", path + "?format=chrome&seconds=0.5")
                for _ in range(20):
                    client.sendto(wire, addr)
                    self.assertEqual(client.recv(512)[3] & 15, 3)
                    time.sleep(.01)
                r = c.getresponse()
                self.assertEqual(r.status, 200)
                self.assertEqual(r.getheader("Content-Type"), "application/json")
                self.assertEqual(r.getheader("Cache-Control"), "no-store")
                events = json.loads(r.read())["traceEvents"]
            finally:
                c.close()
            metrics = get("/metrics", 200).decode()
            busy = 0
            for worker in (0, 1):
                for name, metric in [("busy_us", "worker_busy_seconds_total"),
                                     ("parks", "worker_parks_total"),
                                     ("alive_tasks", "alive_tasks"),
                                     ("global_queue_depth", "global_queue_depth")]:
                    key = 'tokio_%s{worker="%d"} ' % (metric, worker)
                    self.assertEqual(metrics.count(key), 1)
                    track = [e for e in events if e["name"] == f"worker {worker} {name}"]
                    self.assertGreaterEqual(len(track), 2)
                    self.assertTrue(all(e["tid"] == worker and e["ph"] == "C" for e in track))
                    self.assertGreaterEqual(track[-1]["ts"], 500000)
                    values = [e["args"]["value"] for e in track]
                    if name in ("busy_us", "parks"):
                        self.assertEqual(sorted(values), values)
                    if name == "busy_us":
                        busy += values[-1] - values[0]
            self.assertGreater(busy, 0)
            c = HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                c.request("GET", path + "?seconds=30")
                time.sleep(.1)
                get(path, 409)
                get(path + "?format=chrome", 409)
            finally:
                c.close()
            end = time.monotonic() + 3
            while True:
                conn = HTTPConnection("127.0.0.1", port, timeout=3)
                try:
                    conn.request("GET", path + "?seconds=0.01")
                    r = conn.getresponse()
                    if r.status != 409:
                        self.assertEqual(r.status, 200)
                        break
                finally:
                    conn.close()
                self.assertLess(time.monotonic(), end)
                time.sleep(.03)
        resolve(RUST, [sequence("main", "reject 3")], [], env=dict(ENV, MOSDNS_WORKERS="2",
                MOSDNS_PPROF="1"), before=ports.append, exchange=check)

    def test_native_lock_profile(self):
        enabled = GNU_PROFILER and os.environ.get("MOSDNS_TEST_LOCKS") == "1"
        paths = ["/debug/pprof/block", "/debug/pprof/mutex"]
        def get(port, target, status=200, headers=None):
            c = HTTPConnection("127.0.0.1", port, timeout=10)
            try:
                c.request("GET", target, headers=headers or {})
                r = c.getresponse()
                self.assertEqual(r.status, status, target)
                if status == 200 and target.startswith(tuple(paths)):
                    self.assertEqual(r.getheader("Cache-Control"), "no-store")
                    if "debug=" not in target:
                        name = target.split("?")[0].rsplit("/", 1)[1]
                        if "seconds=" in target:
                            name += "-delta"
                        self.assertEqual(r.getheader("Content-Disposition"),
                                         f'attachment; filename="{name}"')
                return r.read()
            finally:
                c.close()

        def inspect(port):
            pages = [get(port, "/"), get(port, "/debug/pprof/")] if WORKER_TRACE else []
            for path in paths:
                for page in pages:
                    self.assertEqual(path.encode() in page, enabled)
                if not enabled:
                    get(port, path, 404)
                    continue
                get(port, path, 403, {"Host": "other.test"})
                get(port, path, 403, {"Origin": "https://other.test"})
                for bad in ("seconds=0", "seconds=61", "seconds=1&debug=1", "debug=bad"):
                    get(port, path + "?" + bad, 400)
                for debug in (1, 2):
                    text = get(port, path + f"?debug={debug}")
                    self.assertIn(b"cycles/second=1000000000", text)
                    self.assertEqual(b"sampling period=1" in text, path.endswith("mutex"))
                for suffix in ("", "?seconds=1"):
                    with tempfile.NamedTemporaryFile(suffix=".pb.gz") as f:
                        f.write(get(port, path + suffix))
                        f.flush()
                        raw = subprocess.check_output(["go", "tool", "pprof", "-raw", f.name],
                                                      timeout=120, text=True, env=ENV)
                    self.assertIn("contentions/count delay/nanoseconds", raw)
                    self.assertEqual("Duration:" in raw, bool(suffix))
        plugins = [sequence("main", "reject 3")]
        resolve(RUST, plugins, [], env=dict(ENV, MOSDNS_PPROF="1"), before=inspect)
        if enabled:
            resolve(RUST, plugins, [], env=dict(ENV, MOSDNS_PPROF="0"),
                    before=lambda port: [get(port, path, 404) for path in paths])

    @unittest.skipUnless(GNU_PROFILER, "GNU/Linux thread creation stacks")
    def test_native_thread_creation(self):
        path = "/debug/pprof/threadcreate"
        def get(port, target, status=200, headers=None):
            conn = HTTPConnection("127.0.0.1", port, timeout=15)
            try:
                conn.request("GET", target, headers=headers or {})
                r = conn.getresponse()
                self.assertEqual(r.status, status)
                if status == 200 and target.startswith(path):
                    self.assertEqual(r.getheader("Cache-Control"), "no-store")
                return r.read()
            finally:
                conn.close()

        def parse(data):
            with tempfile.NamedTemporaryFile(suffix=".pb.gz") as f:
                self.assertEqual(data[:2], b"\x1f\x8b")
                f.write(data)
                f.flush()
                raw = subprocess.check_output(["go", "tool", "pprof", "-raw", f.name],
                                              timeout=120, text=True, env=ENV)
            self.assertIn("threadcreate/count", raw)
            self.assertIn("PeriodType: threadcreate count", raw)
            self.assertIn("Period: 1", raw)
            self.assertIn("Time: ", raw)
            return raw

        def inspect(port):
            self.assertIn(path.encode(), get(port, "/debug/pprof/"))
            get(port, path, 403, {"Host": "other.test"})
            get(port, path, 403, {"Origin": "https://other.test"})
            for suffix in ("?seconds=0", "?seconds=61", "?seconds=1&debug=1", "?debug=bad"):
                get(port, path + suffix, 400)
            # Collect the interval first, with no spare blocking threads.
            # /metrics then requests another one on the API worker.
            conn = HTTPConnection("127.0.0.1", port, timeout=15)
            try:
                conn.request("GET", path + "?seconds=1")
                time.sleep(.1)
                get(port, path, 409)
                get(port, "/metrics")
                response = conn.getresponse()
                self.assertEqual(response.status, 200)
                self.assertEqual(response.getheader("Content-Disposition"),
                                 'attachment; filename="threadcreate-delta"')
                delta = parse(response.read())
            finally:
                conn.close()
            seconds = re.search(r"Duration: ([0-9.]+)", delta)
            self.assertIsNotNone(seconds)
            self.assertGreaterEqual(float(seconds.group(1)), 1)
            self.assertRegex(delta, r"(?m)^\s*1: [0-9 ]+\n\s*thread:\[blocking\]")
            self.assertNotIn("thread:[worker]", delta)
            self.assertNotIn("thread:[log-output]", delta)

            raw = parse(get(port, path))
            self.assertIn("mosdns_rust::", raw)
            for role, count in (("worker", 2), ("log-output", 1)):
                # Optimized builds may unroll the spawn loop into distinct call sites.
                samples = re.findall(rf"(?m)^\s*(\d+):[0-9 ]*\n\s*thread:\[{role}\]", raw)
                self.assertEqual(len(samples), raw.count(f"thread:[{role}]"), raw)
                self.assertEqual(sum(map(int, samples)), count, raw)
            self.assertIn("thread:[blocking]", raw)
            for mode in (1, 2):
                text = get(port, path + f"?debug={mode}").decode()
                self.assertIn("threadcreate profile: total ", text)
                self.assertIn("# thread: log-output", text)
                self.assertIn("# thread: worker", text)
                self.assertIn("# thread: blocking", text)

        plugins = [sequence("main", "reject 3")]
        resolve(RUST, plugins, [], env=dict(ENV, MOSDNS_PPROF="0"),
                before=lambda port: get(port, path, 404))
        with tempfile.TemporaryDirectory() as tmp:
            result = resolve(RUST, plugins, [("thread.test", 1)], before=inspect,
                             env=dict(ENV, MOSDNS_PPROF="1", MOSDNS_WORKERS="2"),
                             log=Path(tmp) / "thread.log",
                             log_options=dict(buffer=dict(enabled=True, flush_interval="20ms")))
            self.assertEqual(result[0][0] & 15, 3)

    @unittest.skipUnless(GNU_PROFILER, "GNU/Linux profiler")
    def test_native_cpu_profile(self):
        plugins = [sequence("main", "reject 3")]
        def request(port, path, code, method="GET", headers=None):
            conn = HTTPConnection("127.0.0.1", port, timeout=15)
            try:
                conn.request(method, "/debug/pprof/" + path, headers=headers or {})
                r = conn.getresponse()
                self.assertEqual(r.status, code, path)
                if code == 200:
                    self.assertEqual(r.getheader("Cache-Control"), "no-store")
                return r.read()
            finally:
                conn.close()

        resolve(RUST, plugins, [], env=dict(ENV, MOSDNS_PPROF="0"),
                before=lambda port: request(port, "", 404))
        ports = []
        def check(client, addr):
            port = ports[0]
            self.assertIn(b"profile?", request(port, "", 200))
            index = HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                index.request("GET", "/debug/pprof")
                self.assertIn(b"/debug/pprof/profile?", index.getresponse().read())
            finally:
                index.close()
            self.assertIn(b"\x00start\x00", request(port, "cmdline", 200))
            request(port, "cmdline", 403, headers={"Host": "other.test"})
            request(port, "cmdline", 403, headers={"Origin": "https://other.test"})
            request(port, "profile", 405, method="HEAD")
            request(port, "profile?seconds=0", 400)
            request(port, "profile?seconds=61", 400)
            self.assertIn(b"num_symbols:", request(port, "symbol", 200))
            c = HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                c.request("GET", "/debug/pprof/profile?seconds=30")
                time.sleep(.1)
                request(port, "profile?seconds=1", 409)
                request(port, "trace?seconds=0.1", 409)
                request(port, "threadcreate", 409)
                # /metrics must still be able to start a blocking thread
                # while CPU profiling holds the only capture permit.
                metrics = HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    metrics.request("GET", "/metrics")
                    self.assertEqual(metrics.getresponse().status, 200)
                finally:
                    metrics.close()
            finally:
                c.close()
            # Disconnect cancels the 30s profile and releases the only slot.
            end = time.monotonic()+8
            while True:
                c = HTTPConnection("127.0.0.1", port, timeout=15)
                try:
                    c.request("GET", "/debug/pprof/profile?seconds=1")
                    if not select.select([c.sock], [], [], .05)[0]:
                        # Keep a DNS worker busy to verify that this is a real
                        # sampled profile, not an empty protobuf container.
                        wire = bytes.fromhex("12340100000100000000000001610000010001")
                        until = time.monotonic()+1.2
                        while time.monotonic() < until:
                            client.sendto(wire, addr)
                            self.assertEqual(client.recv(512)[3] & 15, 3)
                    r = c.getresponse()
                    if r.status != 409:
                        self.assertEqual(r.status, 200)
                        data = r.read()
                        self.assertEqual(data[:2], bytes.fromhex("1f8b"))
                        break
                finally:
                    c.close()
                self.assertLess(time.monotonic(), end)
                time.sleep(.03)
            with tempfile.NamedTemporaryFile(suffix=".pb.gz") as profile:
                profile.write(data)
                profile.flush()
                result = subprocess.run(["go", "tool", "pprof", "-raw", profile.name],
                                        capture_output=True, env=ENV, timeout=30, check=True)
                self.assertIn(b"cpu/nanoseconds", result.stdout)
                self.assertIn(b"mosdns_rust::", result.stdout)
                self.assertNotIn(b"backtrace::backtrace::libunwind::trace", result.stdout)
                pc = re.search(rb"\d+: (0x[1-9a-f][a-f0-9]*) M=\d+ ", result.stdout)
                self.assertIsNotNone(pc, result.stdout[:400])
                address = pc.group(1)
                symbols = request(port, "symbol?" + address.decode(), 200)
                self.assertIn(address + b" ", symbols)
                name = symbols.split(address + b" ", 1)[1].splitlines()[0]
                self.assertIn(name, result.stdout)
            text = request(port, "threadcreate?debug=1", 200)
            counts = re.findall(rb"(?m)^(\d+) @[^\n]*\n# thread: blocking$", text)
            self.assertGreaterEqual(sum(map(int, counts)), 2)
        step = dict(matches="qname full:sample.test", exec="accept")
        plugins = [sequence("main", *([step]*512), "reject 3")]
        resolve(RUST, plugins, [("local.test", 1)], before=ports.append,
                exchange=check, env=dict(ENV, MOSDNS_PPROF="1"))

    @unittest.skipUnless(GNU_PROFILER, "GNU/Linux profiler")
    def test_native_task_profile(self):
        path = "/debug/pprof/goroutine"
        enabled = os.getenv("MOSDNS_TEST_TASKS") == "1"
        def get(port, url, code, headers=None):
            conn = HTTPConnection("127.0.0.1", port, timeout=30)
            try:
                conn.request("GET", url, headers=headers or {})
                r = conn.getresponse()
                self.assertEqual(r.status, code, url)
                if url.startswith(path) and code == 200:
                    self.assertEqual(r.getheader("Cache-Control"), "no-store")
                    self.assertEqual(r.getheader("Content-Type").split(";")[0],
                                     "text/plain" if "?debug=" in url else "application/octet-stream")
                return r.read()
            finally:
                conn.close()

        ports = []
        def check(client, addr):
            port = ports[0]
            for page in ("/", "/debug/pprof/"):
                self.assertEqual(path.encode() in get(port, page, 200), enabled)
            if not enabled:
                get(port, path, 404)
                return
            get(port, path, 403, {"Host": "other.test"})
            get(port, path, 403, {"Origin": "https://other.test"})
            get(port, path + "?debug=3", 400)
            # An idle socket readiness wait need not produce a Tokio leaf.
            # Park a real query in a timer and check a second request can
            # complete on the same UDP flow while the first is suspended.
            slow = bytes.fromhex("12340100000100000000000001610000010001")
            fast = bytes.fromhex("43210100000100000000000001620000010001")
            client.settimeout(5)
            def capture(url):
                # Use a fresh timer per snapshot. Symbol resolution may
                # take longer than the timer on a cold or busy host.
                client.sendto(slow, addr)
                client.sendto(fast, addr)
                self.assertEqual(client.recv(512)[:2], fast[:2])
                data = get(port, url, 200)
                self.assertEqual(client.recv(512)[:2], slow[:2])
                return data
            for mode in ("1", "2"):
                stacks = capture(path + "?debug=" + mode)
                for worker in (0, 1):
                    self.assertIn(f"worker {worker} task ".encode(), stacks)
                self.assertTrue(b"mosdns_rust::engine::" in stacks)
            with tempfile.NamedTemporaryFile(suffix=".pb.gz") as profile:
                profile.write(capture(path))
                profile.flush()
                raw = subprocess.check_output(["go", "tool", "pprof", "-raw", profile.name],
                                              env=ENV, timeout=30)
                self.assertIn(b"tokio_tasks/count", raw)
                self.assertTrue(re.search(rb"mosdns_rust(?:\[[0-9a-f]+\])?::engine::", raw))
                for worker in (0, 1):
                    self.assertIn(f"worker:[{worker}]".encode(), raw)

        rules = [sequence("main", dict(matches="qname full:a", exec="sleep 1500"), "reject 3")]
        resolve(RUST, rules, [], env=dict(ENV, MOSDNS_PPROF="0"),
                before=lambda port: get(port, path, 404))
        answer = resolve(RUST, rules, [("local.test", 1)], before=ports.append, exchange=check,
                         env=dict(ENV, MOSDNS_WORKERS="2", MOSDNS_PPROF="1"))
        self.assertEqual(answer[0][0] & 15, 3)

    @unittest.skipUnless(os.getenv("MOSDNS_TEST_HEAP") == "1", "requires --features heap-profile")
    def test_native_heap_profile(self):
        def get(port, path, code, headers=None):
            conn = HTTPConnection("127.0.0.1", port, timeout=30)
            try:
                conn.request("GET", path, headers=headers or {})
                r = conn.getresponse()
                self.assertEqual(r.status, code, path)
                if path == "/debug/pprof/heap" and code == 200:
                    self.assertEqual(r.getheader("Content-Type"), "application/octet-stream")
                    self.assertEqual(r.getheader("Cache-Control"), "no-store")
                return r.read()
            finally:
                conn.close()
        def inspect(port):
            heap = "/debug/pprof/heap"
            self.assertIn(heap.encode(), get(port, "/", 200))
            self.assertIn(heap.encode(), get(port, "/debug/pprof/", 200))
            get(port, heap, 403, {"Host":"other.test"})
            get(port, heap, 403, {"Origin":"https://other.test"})
            get(port, "/debug/pprof/profile?seconds=1", 404)
            allocs = "/debug/pprof/allocs"
            get(port, allocs, 403, {"Host":"other.test"})
            if not cumulative:
                get(port, allocs, 409)
            else:
                assert_profile(get(port, allocs, 200), b"alloc_space/bytes")
            assert_profile(get(port, heap, 200), b"inuse_space/bytes")

        def assert_profile(data, sample):
            with tempfile.NamedTemporaryFile(suffix=".pb.gz") as profile:
                self.assertEqual(data[:2], bytes.fromhex("1f8b"))
                profile.write(data)
                profile.flush()
                raw = subprocess.check_output(["go", "tool", "pprof", "-raw", profile.name],
                                              env=ENV, timeout=30)
                self.assertIn(sample, raw)
                self.assertIn(b"mosdns_rust::", raw)
                self.assertRegex(raw, rb"(?m)^\s*[1-9]\d*:\s+\d+")
        env = dict(ENV, MOSDNS_PPROF="1", _RJEM_MALLOC_CONF="prof:true,prof_active:true,lg_prof_sample:14")
        rules = [sequence("main", "reject 3")]
        for disabled in [dict(env, MOSDNS_PPROF="0"), dict(env, _RJEM_MALLOC_CONF="prof:false"),
                         dict(env, _RJEM_MALLOC_CONF="prof:true,prof_active:false")]:
            resolve(RUST, rules, [], env=disabled,
                    before=lambda port: get(port, "/debug/pprof/heap", 404))
        # Keep a populated hosts table live while profiling.
        hosts = [f"host{i}.test 192.0.2.91" for i in range(10000)]
        rules = [dict(type="hosts", tag="h", args=dict(entries=hosts)), sequence("main", "$h")]
        for cumulative in (False, True):
            conf = env["_RJEM_MALLOC_CONF"] + (",prof_accum:true" if cumulative else "")
            with self.subTest(cumulative=cumulative):
                result = resolve(RUST, rules, [("host1.test", 1)],
                                 env=dict(env, _RJEM_MALLOC_CONF=conf), before=inspect)
                self.assertEqual(result[0][-1][1], socket.inet_aton("192.0.2.91"))

    def test_api_directory(self):
        def directory(port):
            conn = HTTPConnection("127.0.0.1", port, timeout=2)
            try:
                conn.request("GET", "/")
                response = conn.getresponse()
                self.assertEqual(response.status, 200)
                self.assertEqual(response.getheader("Content-Type"), "text/plain; charset=utf-8")
                lines = response.read().decode().splitlines()
                self.assertEqual(lines[:3], ["Invalid request GET /", "", "Available api urls:"])
                entries = [line for line in lines[3:] if "/debug/pprof" not in line]
                self.assertIn("GET /metrics", entries)
                self.assertIn("POST /plugins/names/reload", entries)
                self.assertIn("GET /plugins/store/dump", entries)
                self.assertIn("GET /plugins/rv/", entries)
                self.assertEqual("POST /status/trace" in entries, status)
                if binary == RUST:
                    self.assertEqual("GET /debug/pprof/profile" in lines, profile)
                    self.assertEqual("GET /debug/pprof/threadcreate" in lines, profile)
                    self.assertEqual("GET /debug/pprof/trace" in lines, status and WORKER_TRACE)
                    self.assertEqual("GET /debug/pprof/cmdline" in lines, status and WORKER_TRACE)
                results.append(entries)
            finally:
                conn.close()
        names = tempfile.NamedTemporaryFile()
        self.addCleanup(names.close)
        plugins = [dict(tag="store", type="cache"), dict(tag="rv", type="reverse_lookup"),
                   dict(tag="names", type="domain_set", args=dict(manual_reload=True, files=[names.name])),
                   sequence("main", "reject 3")]
        for status in [False, True]:
            results = []
            profile = status and GNU_PROFILER
            for binary in (GO, RUST):
                resolve(binary, plugins, [], before=directory, api_options=dict(status=status),
                        env=dict(ENV, MOSDNS_PPROF=str(int(status))))
            self.assertEqual(*results)

    def test_nested_manual_reload(self):
        for binary in (GO, RUST):
            with self.subTest(binary=binary), tempfile.TemporaryDirectory() as tmp:
                names = Path(tmp) / "rules"
                names.write_text("full:old.test\n")
                plugins = [dict(type="domain_set", tag="team/set",
                                args=dict(files=[str(names)], manual_reload=True)),
                           sequence("main", dict(matches="qname $team/set", exec="reject 3"), "reject 5")]
                ports = []
                def exchange(client, addr):
                    def request(method, path):
                        c = HTTPConnection("127.0.0.1", ports[0], timeout=3)
                        try:
                            c.request(method, path)
                            r = c.getresponse()
                            return r.status, r.getheader("Content-Type"), r.getheader("X-Content-Type-Options"), r.read()
                        finally:
                            c.close()

                    def answers():
                        result = []
                        for label in (b"old", b"new"):
                            packet = bytes.fromhex("00010100000100000000000003")+label+b"\x04test\0\0\x01\0\x01"
                            client.sendto(packet, addr)
                            reply, peer = client.recvfrom(512)
                            self.assertEqual(peer, addr)
                            self.assertEqual(reply[12:], packet[12:])
                            result.append(reply[3] & 15)
                        return result

                    route = "/plugins/team/set/reload"
                    self.assertIn(("POST "+route).encode(), request("GET", "/")[3].splitlines())
                    self.assertEqual(answers(), [3, 5])
                    names.write_text("full:new.test\n")
                    for method, path in [("GET", route), ("POST", route+"/"),
                                         ("POST", "/plugins/team%2Fset/reload"),
                                         ("POST", "/plugins/team/set/rel%6Fad")]:
                        status, mime, _, data = request(method, path)
                        self.assertEqual((status, mime), (200, "text/plain; charset=utf-8"))
                        self.assertEqual(data.splitlines()[0], f"Invalid request {method} {path}".encode())
                        self.assertEqual(answers(), [3, 5])
                    self.assertEqual(request("POST", route), (204, None, None, b""))
                    self.assertEqual(answers(), [5, 3])
                    names.write_text("regexp:(\n")
                    self.assertEqual(request("POST", route),
                                     (500, "text/plain; charset=utf-8", "nosniff", b"failed to reload rules\n"))
                    self.assertEqual(answers(), [5, 3])
                resolve(binary, plugins, [], before=ports.append, exchange=exchange)

    def test_plugin_mount_precedence(self):
        directories = []
        for binary in (GO, RUST):
            with self.subTest(binary=binary), tempfile.TemporaryDirectory() as tmp:
                names = Path(tmp) / "rules"
                names.write_text("full:old.test\n")
                def rules(tag):
                    return dict(tag=tag, type="domain_set", args=dict(files=[str(names)], manual_reload=True))
                plugins = [rules("a"), dict(type="cache", tag="a/reload"),
                           dict(type="cache", tag="b"), rules("b/flush"), rules("c+d"),
                           rules("e:f"), rules("space x"), dict(type="cache", tag="sub/cache"),
                           rules("team/set/"), dict(type="cache", tag="c/"),
                           dict(type="reverse_lookup", tag="rv/"), rules("parent"),
                           dict(type="cache", tag="parent/reload/"),
                           rules("b/load_dump"), rules("b/dump/deeper"), rules("b/flush/z"),
                           rules("b+"), rules("b0"), rules("多级/规则"),
                           sequence("main", dict(matches="qname $a", exec="reject 3"),
                                    "$b", "$sub/cache", "black_hole 192.0.2.1")]
                ports = []
                def exchange(client, addr):
                    def call(method, path, expected=200):
                        c = HTTPConnection("127.0.0.1", ports[0], timeout=3)
                        try:
                            c.request(method, path)
                            r = c.getresponse()
                            data = r.read()
                            self.assertEqual(r.status, expected, (path, data))
                            return data
                        finally:
                            c.close()

                    def query(label):
                        packet = bytes.fromhex("00010100000100000000000003")+label+b"\x04test\0\0\x01\0\x01"
                        client.sendto(packet, addr)
                        reply, peer = client.recvfrom(512)
                        self.assertEqual(peer, addr)
                        self.assertEqual(reply[12:len(packet)], packet[12:])
                        return reply[3] & 15

                    self.assertEqual(query(b"new"), 0)
                    dumps = ["/plugins/b/dump", "/plugins/sub/cache/dump"]
                    before = [call("GET", p) for p in dumps]
                    for dump in before:
                        self.assertIn(b"new.test.", gzip.decompress(dump))
                    names.write_text("full:new.test\n")
                    for method, path in [("POST", "/plugins/a/reload"), ("GET", "/plugins/b/flush"),
                                         ("POST", "/plugins/b/load_dump"), ("GET", "/plugins/sub%2Fcache/flush"),
                                         ("GET", "/plugins/sub/cache/%66lush"),
                                         ("POST", "/plugins/c%2Bd/reload"), ("POST", "/plugins/e%3Af/reload")]:
                        self.assertTrue(call(method, path).startswith(f"Invalid request {method} {path}\n".encode()))
                    self.assertEqual(query(b"old"), 3)
                    self.assertEqual([call("GET", p) for p in dumps], before)
                    listing = call("GET", "/").splitlines()
                    for line in (b"POST /plugins/team/set/reload", b"GET /plugins/c/dump", b"GET /plugins/rv/"):
                        self.assertIn(line, listing)
                    for path in ("c/dump", "parent/reload/dump"):
                        gzip.decompress(call("GET", "/plugins/" + path))
                    self.assertEqual(call("GET", "/plugins/rv/?ip=192.0.2.1"), b"")
                    for path in ("rv", "rv//", "c//dump", "team/set//reload"):
                        method = "POST" if path.endswith("reload") else "GET"
                        self.assertTrue(call(method, "/plugins/"+path).startswith(b"Invalid request "))
                    for tag in ["c+d", "e:f", "space%20x", "b/flush", "team/set", "parent"]:
                        self.assertEqual(call("POST", f"/plugins/{tag}/reload", 204), b"")
                    # Walk lists registered actions even if a child mount
                    # wins dispatch. Preserve order and the original tag text.
                    for line in (b"GET /plugins/b/flush", b"POST /plugins/a/reload",
                                 b"POST /plugins/b/load_dump", b"POST /plugins/b/flush/reload",
                                 b"POST /plugins/space x/reload", "POST /plugins/多级/规则/reload".encode()):
                        self.assertIn(line, listing)
                    directories.append([line for line in listing if b"/debug/pprof" not in line])
                resolve(binary, plugins, [], before=ports.append, exchange=exchange)
        self.assertEqual(len(directories), 2)
        self.assertEqual(*directories)

    def test_loopback_plugin_directory(self):
        with tempfile.NamedTemporaryFile() as rules:
            plugins = [dict(tag="store", type="cache"), dict(tag="rv", type="reverse_lookup"),
                       dict(tag="names", type="domain_set", args=dict(files=[rules.name], manual_reload=True)),
                       sequence("main", "reject 3")]
            def run(binary):
                rows = []
                def check(port):
                    for path, correct in [
                        ("/plugins/store/flush", "GET"), ("/plugins/store/dump", "GET"),
                        ("/plugins/store/load_dump", "POST"), ("/plugins/names/reload", "POST"),
                        ("/plugins/rv", "GET"), ("/plugins/rv/", "GET"),
                        ("/plugins/other/reload", None), ("/plugins/store", None),
                        ("/plugins/names/", None), ("/plugins/store/other", None),
                        ("/missing", None), ("/status/other", None),
                    ]:
                        for method in ("GET", "HEAD", "POST", "OPTIONS", "PATCH"):
                            if method == correct:
                                continue
                            c = HTTPConnection("127.0.0.1", port, timeout=3)
                            try:
                                target = path + "?token=private" if binary == RUST else path
                                c.request(method, target, b"ignored")
                                r = c.getresponse()
                                data = r.read()
                                self.assertEqual(r.status, 200, (path, method, data))
                                self.assertEqual(r.getheader("Content-Type"), "text/plain; charset=utf-8")
                                if method == "HEAD":
                                    self.assertEqual(data, b"")
                                    continue
                                lines = data.decode().splitlines()
                                self.assertEqual(lines[:3], [f"Invalid request {method} {path}", "",
                                                             "Available api urls:"])
                                self.assertNotIn(b"private", data)
                                self.assertNotIn(b"ignored", data)
                                rows.append([line for line in lines if "/debug/pprof" not in line])
                            finally:
                                c.close()
                resolve(binary, plugins, [], before=check)
                return rows
            self.assertEqual(run(GO), run(RUST))

    def test_loopback_api_methods(self):
        paths = ["/", "/metrics", "/status", "/status/", "/status/app.js", "/status/style.css",
                 "/status/flow.js", "/status/graph", "/status/upstreams", "/status/trace"]
        methods = ("GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS")
        plugins = [dict(tag="store", type="cache"), sequence("main", "reject 3")]
        def run(binary, status):
            rows = []
            def check(port):
                for path in paths:
                    for method in methods:
                        if method == ("POST" if path == "/status/trace" else "GET"):
                            continue
                        c = HTTPConnection("127.0.0.1", port, timeout=3)
                        try:
                            target = path + "?token=private" if binary == RUST else path
                            c.request(method, target, body=b"ignored")
                            r = c.getresponse()
                            body = r.read()
                            self.assertEqual(r.status, 200, (method, path))
                            self.assertEqual(r.getheader("Content-Type"), "text/plain; charset=utf-8")
                            if method == "HEAD":
                                self.assertEqual(body, b"")
                                continue
                            lines = body.decode().splitlines()
                            self.assertEqual(lines[:3], [f"Invalid request {method} {path}", "",
                                                         "Available api urls:"])
                            self.assertNotIn(b"ignored", body)
                            self.assertNotIn(b"private", body)
                            self.assertIn("GET /plugins/store/flush", lines)
                            self.assertEqual("POST /status/trace" in lines, status)
                            rows.append([line for line in lines if "/debug/pprof" not in line])
                        finally:
                            c.close()
            resolve(binary, plugins, [], before=check, api_options=dict(status=status))
            return rows
        for active in (False, True):
            with self.subTest(status=active):
                self.assertEqual(run(GO, active), run(RUST, active))

    def test_disabled_status_directory(self):
        plugins = [dict(type="cache", tag="store"),
                   sequence("main", "debug_print traced", "black_hole 192.0.2.65")]
        def run(binary):
            rows = []
            def check(port):
                for path in ("", "/", "/app.js", "/style.css", "/flow.js", "/graph", "/upstreams", "/trace"):
                    payload = dict(entry=0, name="private.test") if path=="/trace" else None
                    code, headers, data = self.status_request(port, path, payload)
                    self.assertEqual(code, 200)
                    self.assertEqual(headers["content-type"], "text/plain; charset=utf-8")
                    lines = data.decode().splitlines()
                    method = "POST" if payload else "GET"
                    self.assertEqual(lines[:3], [f"Invalid request {method} /status{path}", "", "Available api urls:"])
                    self.assertIn("GET /plugins/store/dump", lines)
                    self.assertNotIn(b"private.test", data)
                    self.assertFalse(any("/status" in row for row in lines[3:]))
                    rows.append([line for line in lines if "/debug/pprof" not in line])
                    if binary == RUST:
                        self.assertEqual(headers["cache-control"], "no-store")
                        self.assertEqual(headers["x-content-type-options"], "nosniff")
                        query = self.status_request(port, path+"?secret=private", payload)
                        self.assertEqual(query[0], 200)
                        self.assertEqual(query[2], data)
            with tempfile.TemporaryDirectory() as folder:
                log = Path(folder) / "disabled.log"
                resolve(binary, plugins, [("live.test",1)], after=check, log=log, api_options=dict(status=False))
                logs = [json.loads(line) for line in log.read_text().splitlines()]
                queries = [x["query"] for x in logs if x["msg"]=="traced" and "query" in x]
                self.assertEqual(len(queries),1)
                self.assertIn("live.test.", queries[0])
            return rows
        self.assertEqual(run(GO), run(RUST))

    def test_api_directory_nested_tags(self):
        plugins = [dict(tag="team", type="cache"), dict(tag="team/flush", type="reverse_lookup"),
                   dict(tag="sub/cache", type="cache"), sequence("main", "$team/flush",
                       "$team", dict(matches="has_resp", exec="accept"), "black_hole 192.0.2.1")]
        directories = []
        def check(port):
            def get(path):
                conn = HTTPConnection("127.0.0.1", port, timeout=3)
                try:
                    conn.request("GET", path)
                    r = conn.getresponse()
                    self.assertEqual(r.status, 200, path)
                    return r.read()
                finally:
                    conn.close()
            listing = get("/").decode().splitlines()
            directories.append([line for line in listing if "/debug/pprof" not in line])
            self.assertIn("GET /plugins/team/flush", listing)
            self.assertIn("GET /plugins/team/flush/", listing)
            self.assertIn("GET /plugins/sub/cache/dump", listing)
            paths = ["/plugins/team/flush", "/plugins/team/flush/"]
            if binary == RUST:
                self.assertTrue(get("/plugins/sub%2Fcache/dump"))
                paths.append("/plugins/team%2Fflush/")
            snapshot = get("/plugins/team/dump")
            self.assertIn(b"local.test.", gzip.decompress(snapshot))
            for path in paths:
                self.assertEqual(get(path+"?ip=192.0.2.1"), b"local.test.")
            self.assertEqual(get("/plugins/team/dump"), snapshot)
        for binary in (GO, RUST):
            resolve(binary, plugins, [("local.test", 1)], after=check)
        self.assertEqual(*directories)

    def test_offline_api_address_diagnostics(self):
        with tempfile.TemporaryDirectory() as folder:
            config = Path(folder) / "api.json"
            for address in (False, -1, "private-no-port", "127.0.0.1:99999", "[::1]:bad?"):
                for binary in (GO, RUST):
                    with self.subTest(address=address, binary=binary):
                        config.write_text(json.dumps(dict(api=dict(http=address, status=True))))
                        check = subprocess.run([binary, "config", "check", "-c", config],
                                               env=ENV, capture_output=True, timeout=5)
                        self.assertEqual(check.returncode, 0, check.stderr)
                        if binary == RUST:
                            self.assertIn(b"warning: invalid api.http", check.stderr)
                            self.assertNotIn(b"private-no-port", check.stderr + check.stdout)
                        start = subprocess.run([binary, "start", "-c", config],
                                               env=ENV, capture_output=True, timeout=5)
                        self.assertEqual(start.returncode, 1)
            config.write_text(json.dumps(dict(api=dict(http="private-no-port"),
                                              plugins=[dict(type="unknown-plugin")])))
            for binary in (GO, RUST):
                check = subprocess.run([binary, "config", "check", "-c", config],
                                       env=ENV, capture_output=True, timeout=5)
                self.assertEqual(check.returncode, 1)
            dotenv = Path(folder) / "api.env"
            dotenv.write_text("api.http=private-no-port\n")
            check = subprocess.run([RUST, "config", "check", "-c", dotenv], env=ENV,
                                   capture_output=True, timeout=5, check=True)
            self.assertIn(b"warning: invalid api.http", check.stderr)
            self.assertNotIn(b"private-no-port", check.stderr + check.stdout)

    def test_api_listeners(self):
        with tempfile.TemporaryDirectory() as folder:
            config = Path(folder) / "api.yaml"
            for address in ["127.0.0.1:http", "[::1%lo]:0", "localhost:"]:
                config.write_text(json.dumps(dict(api=dict(http=address))))
                for binary in (GO, RUST):
                    subprocess.run([binary, "config", "check", "-c", config],
                                   env=ENV, capture_output=True, timeout=5, check=True)
            # The event preserves the original spelling, including port
            # zero. Rust also reports the bound endpoint on stderr.
            cases = [("127.0.0.1:0", True), ("[127.0.0.1]:0", True),
                     ("localhost:", True), ("LOCALHOST:0", False)]
            if socket.has_ipv6:
                cases.append(("[::1]:0", True))
            for index, (address, status) in enumerate(cases):
                for binary in (GO, RUST):
                    with self.subTest(address=address, binary=binary), tempfile.TemporaryFile() as output:
                        log = Path(folder) / f"{index}-{binary == RUST}.log"
                        config.write_text(json.dumps(dict(api=dict(http=address),
                            log=dict(format="json", file=str(log)))))
                        proc = subprocess.Popen([binary, "start", "-c", config], env=ENV,
                                                stdout=output, stderr=subprocess.STDOUT)
                        try:
                            end = time.monotonic()+5
                            while not log.exists() or b"starting api http server" not in log.read_bytes():
                                self.assertIsNone(proc.poll())
                                self.assertLess(time.monotonic(), end)
                                time.sleep(.01)
                            row = next(json.loads(line) for line in log.read_text().splitlines()
                                       if "starting api http server" in line)
                            del row["ts"]
                            self.assertEqual(row, dict(msg="starting api http server", level="info", addr=address))
                            if binary == GO:
                                continue
                            ready = os.pread(output.fileno(), 4096, 0).splitlines()[0].decode()
                            self.assertIn("native API, 1 workers, api bound ", ready)
                            host, port = ready.split("api bound ")[1].rsplit(":", 1)
                            self.assertTrue(ipaddress.ip_address(host.strip("[]")).is_loopback)
                            self.assertNotEqual(port, "0")
                            conn = HTTPConnection(host.strip("[]"), int(port), timeout=2)
                            try:
                                conn.request("GET", "/status/graph")
                                response = conn.getresponse()
                                self.assertEqual(response.status, 200)
                                body = response.read()
                                self.assertEqual(b'"plugins"' in body, status)
                                self.assertEqual(body.startswith(b"Invalid request GET /status/graph"), not status)
                            finally:
                                conn.close()
                        finally:
                            if proc.poll() is None:
                                proc.terminate()
                            proc.wait(timeout=3)

    def test_dynamic_listeners(self):
        def check(_, __):
            until = time.monotonic()+2
            while True:
                lines = log.read_text().splitlines()
                if sum("server started" in s for s in lines) >= 4:
                    break
                self.assertLess(time.monotonic(), until, lines)
                time.sleep(.01)
            addresses = {}
            for line in lines:
                row = json.loads(line)
                if "server started" in row["msg"]:
                    host, port = row["addr"].rsplit(":", 1)
                    self.assertNotEqual(port, "0")
                    addresses.setdefault(row["msg"], []).append((host.strip("[]"), int(port)))
            wire = struct.pack("!6H", 35, 256, 1, 0, 0, 0) + b"\4test\0\0\1\0\1"
            udp = addresses["udp server started"]
            self.assertEqual(len(set(udp)), 2)
            for host,port in udp:
                family = socket.AF_INET6 if ":" in host else socket.AF_INET
                for _ in range(8):
                    with socket.socket(family, socket.SOCK_DGRAM) as client:
                        client.settimeout(1)
                        client.sendto(wire, (host, port))
                        data, peer = client.recvfrom(2048)
                        self.assertEqual(peer[:2], (host, port))
                        self.assertEqual(data[-4:], b"\xc0\0\2\1")
            with socket.create_connection(addresses["tcp server started"][0], timeout=1) as client:
                client.sendall(struct.pack("!H", len(wire)) + wire)
                with client.makefile("rb") as reader:
                    data = reader.read(int.from_bytes(reader.read(2), "big"))
                self.assertEqual(data[-4:], b"\xc0\0\2\1")
            c = HTTPConnection(*addresses["http server started"][0], timeout=2)
            try:
                c.request("POST", "/dns", wire, {"Content-Type": "application/dns-message"})
                r = c.getresponse()
                self.assertEqual(r.status, 200)
                self.assertEqual(r.read()[-4:], b"\xc0\0\2\1")
            finally:
                c.close()

        with tempfile.TemporaryDirectory() as folder:
            plugins = [
                sequence("main", "black_hole 192.0.2.1"),
                dict(type="http_server", args=dict(listen="localhost:0",
                                                   entries=[dict(path="/dns", exec="main")])),
                dict(type="tcp_server", args=dict(listen="127.0.0.1:0", entry="main")),
                dict(type="udp_server", args=dict(listen="localhost:0", entry="main")),
            ]
            for binary in (GO, RUST):
                log = Path(folder) / ("go.log" if binary == GO else "rust.log")
                with self.subTest(binary=binary):
                    resolve(binary, plugins, [], log=log, exchange=check, env=dict(ENV, MOSDNS_WORKERS="3"))

    def test_doh_post_size_limit(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        plugins = [
            sequence("main", "black_hole 192.0.2.1"),
            dict(type="http_server", args=dict(listen=f"127.0.0.1:{port}",
                                               src_ip_header="X-Forwarded-For",
                                               entries=[dict(path="/dns", exec="main")])),
        ]
        headers = {"Content-Type": "application/dns-message"}
        query = struct.pack("!6H", 13, 256, 1, 0, 0, 0) + b"\x03abc\0\0\1\0\1"
        # The 65,536th byte would complete the last EDNS option. The DNS
        # decoder must never see that byte, even if it shares a body frame.
        length = 65536 - len(query) - 11
        incomplete = (query[:11] + b"\1" + query[12:] + b"\0" +
                      struct.pack("!HHIHHH", 41, 4096, 0, length, 12, length - 4) +
                      bytes(length - 4))
        self.assertEqual(len(incomplete), 65536)
        def run(binary):
            results = []
            def send(_, __):
                for chunked in (False, True):
                    web = HTTPConnection("127.0.0.1", port, timeout=4)
                    try:
                        web.connect()
                        original = web.sock
                        for source, expected in [("bad", 400), ("192.0.2.2", 200)]:
                            web.request("POST", "/dns", [query] if chunked else query,
                                        {**headers, "X-Forwarded-For": source}, encode_chunked=chunked)
                            response = web.getresponse()
                            self.assertEqual(response.status, expected)
                            results.append((response.status, response.read()[-4:]))
                            self.assertIs(web.sock, original)
                        for body in [query.ljust(n, b"x") for n in (65534, 65535, 65536, 70000)] + [incomplete]:
                            payload = [body[:1], body[1:65534], body[65534:]] if chunked else body
                            web.request("POST", "/dns", payload, headers, encode_chunked=chunked)
                            response = web.getresponse()
                            data = response.read()
                            self.assertEqual(response.status, 400 if body == incomplete else 200)
                            if response.status == 200:
                                self.assertEqual(data[-4:], socket.inet_aton("192.0.2.1"))
                            results.append((response.status, data[:21], data[-14:]))
                            self.assertIs(web.sock, original)
                            web.request("POST", "/dns", b"\0\x63" + query[2:], headers)
                            response = web.getresponse()
                            self.assertEqual(response.status, 200)
                            self.assertEqual(response.read()[:2], b"\0\x63")
                            self.assertIs(web.sock, original)
                        for extra in (262143, 262144, 262145):
                            body = query.ljust(65535 + extra, b"x")
                            web.request("POST", "/dns", [body] if chunked else body, headers,
                                        encode_chunked=chunked)
                            response = web.getresponse()
                            self.assertEqual(response.status, 200)
                            self.assertEqual(response.read()[-4:], socket.inet_aton("192.0.2.1"))
                            close = extra > 262144 if chunked else extra >= 262144
                            self.assertEqual(web.sock is None, close)
                            results.append(response.getheader("Connection"))
                        for valid, expect, sizes in [
                            (False, False, (262143, 262144, 262145)),
                            (False, True, (21, 65535)),
                            (True, True, (21, 65534, 65535, 65536)),
                        ]:
                            hdr = dict(headers) if valid else {"Content-Type": "text/plain"}
                            if expect:
                                hdr["Expect"] = "100-continue"
                            for size in sizes:
                                body = query.ljust(size, b"x")
                                if expect:
                                    # Wait for the interim response instead of racing
                                    # a rejection by sending a body unconditionally.
                                    web.putrequest("POST", "/dns")
                                    for key, value in hdr.items():
                                        web.putheader(key, value)
                                    if chunked:
                                        web.putheader("Transfer-Encoding", "chunked")
                                    else:
                                        web.putheader("Content-Length", str(size))
                                    web.endheaders()
                                    if valid:
                                        interim = b"HTTP/1.1 100 Continue\r\n\r\n"
                                        self.assertEqual(web.sock.recv(len(interim), socket.MSG_WAITALL), interim)
                                        web.send((f"{size:x}\r\n".encode() + body + b"\r\n0\r\n\r\n")
                                                 if chunked else body)
                                else:
                                    web.request("POST", "/dns", [body] if chunked else body, hdr,
                                                encode_chunked=chunked)
                                response = web.getresponse()
                                self.assertEqual(response.status, 200 if valid else 400)
                                data = response.read()
                                results.append((size, valid, expect, chunked, data[-4:],
                                                web.sock is None, response.getheader("Connection")))
                    finally:
                        web.close()
            resolve(binary, plugins, [], exchange=send)
            return results
        self.assertEqual(run(GO), run(RUST))

    def test_doh_get_parameters(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        plugins = [
            sequence("main", "black_hole 192.0.2.1"),
            dict(type="http_server", args=dict(listen=f"127.0.0.1:{port}",
                                               entries=[dict(path="/dns", exec="main")])),
        ]
        packet = struct.pack("!6H", 13, 256, 1, 0, 0, 0) + b"\x03abc\0\0\1\0\1"
        wire = base64.urlsafe_b64encode(packet).rstrip(b"=").decode()
        encoded = "dns=" + wire
        cases = [
            "", "dns", encoded, "%64%6E%73=" + wire, "dns=" + wire + "=", "dns=" + wire + "==",
            "dns=&" + encoded, "dns&" + encoded, encoded + "&dns=invalid",
            "dns=%%&" + encoded, "dns=%a&" + encoded, "dns=%zz&" + encoded,
            "dns=%ff&" + encoded, "dns=+&" + encoded, "dns=%20&" + encoded,
            "dns=;&" + encoded, "dns=%3B&" + encoded, "dns=bad;foo=1&" + encoded,
            "dns=!&" + encoded, "extra=1&&" + encoded, "dns=%0D%0A" + wire,
            "dns=" + wire[:10] + "%0a" + wire[10:], encoded + "%0D", encoded + "%09",
            "dns=" + "".join(f"%{ord(c):02x}" for c in wire), encoded + "&bad=%",
        ]
        # One or two omitted padding bytes leave two or four unused bits.
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        for name, bits in [(b"ab", 2), (b"a", 4)]:
            raw = packet[:12] + bytes([len(name)]) + name + packet[-5:]
            text = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
            last = alphabet.index(text[-1])
            self.assertEqual(last % (1 << bits), 0)
            cases.extend("dns=" + text[:-1] + alphabet[last + v] for v in range(1 << bits))
        def run(binary):
            results = []
            def send(_, __):
                client = HTTPConnection("127.0.0.1", port, timeout=2)
                try:
                    for query in cases:
                        client.request("GET", "/dns?" + query, headers={"Accept": "application/dns-message"})
                        response = client.getresponse()
                        body = response.read()
                        if response.status == 200:
                            self.assertEqual(body[-4:], bytes([192, 0, 2, 1]))
                            self.assertEqual(response.getheader("Content-Type"), "application/dns-message")
                        else:
                            self.assertEqual(response.status, 400)
                        # Compare the header, question and fixed-length A
                        # record fields without depending on owner compression.
                        end = 18 + body[12] if response.status == 200 else len(body)
                        results.append((response.status, body[:end], body[-14:]))
                finally:
                    client.close()
            resolve(binary, plugins, [], exchange=send)
            return results
        expected, actual = run(GO), run(RUST)
        for query, go, rust in zip(cases, expected, actual, strict=True):
            with self.subTest(query=query):
                self.assertEqual(go, rust)

    def test_serve_mux_special_targets(self):
        paths = ["/x/./<hello>", "/dir?q=<a>&n=2", "/dir?q=<a>#x", "/dir//%2F<a>",
                 "/dir//%a0<a>", "/dir//a\\b", "/dir?q=\"hello\"", "/dns#suffix", "/dns",
                 "/%2Fexample.test//<a>", "/dir//~%2f#hi", "/dir//%2e%2e/<a>"]
        methods = ["GET", "HEAD", "POST", "PUT", "OPTIONS"]
        def run(binary):
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]
            plugins = [sequence("main", "reject 3"),
                       dict(type="http_server", args=dict(listen=f"127.0.0.1:{port}",
                            entries=[dict(path=p, exec="main") for p in ("/dir/", "/dns", "CONNECT /../", "CONNECT /./")]))]
            results = []
            def check(*_):
                client = HTTPConnection("127.0.0.1", port, timeout=3)
                try:
                    for method in methods:
                        for path in paths:
                            client.request(method, path)
                            r = client.getresponse()
                            location = r.getheader("Location")
                            self.assertFalse(location and location.startswith("//"))
                            results.append((r.status, location, r.getheader("Content-Type"), r.read()))
                finally:
                    client.close()
                for root in ("/.", "/.."):
                    client = HTTPConnection("127.0.0.1", port, timeout=3)
                    try:
                        client.request("CONNECT", root)
                        r = client.getresponse()
                        self.assertEqual((r.status, r.getheader("Location"), r.read()), (307, "/", b""))
                    finally:
                        client.close()
                # Reuse the same connection after uploads with target-like bytes.
                for framing, body in [(b"Content-Length: 5", b" /#<>"),
                                      (b"Transfer-Encoding: chunked", b"5\r\n /#<>\r\n0\r\n\r\n")]:
                    with socket.create_connection(("127.0.0.1", port), timeout=3) as stream:
                        stream.sendall(b"POST /missing HTTP/1.1\r\nHost: localhost\r\n" + framing +
                                       b"\r\n\r\n" + body + b"GET /dir?x=<a> HTTP/1.1\r\n"
                                       b"Host: localhost\r\nConnection: close\r\n\r\n")
                        with stream.makefile("rb") as reader:
                            for code in [404, 307]:
                                self.assertEqual(int(reader.readline().split()[1]), code)
                                fields = {}
                                while (line := reader.readline().rstrip(b"\r\n")):
                                    k, v = line.split(b":", 1)
                                    fields[k.lower()] = v.strip()
                                length = int(fields[b"content-length"])
                                content = reader.read(length)
                                self.assertEqual(len(content), length)
                                if code == 307:
                                    self.assertEqual(fields[b"location"], b"/dir/?x=<a>")
                                    self.assertIn(b"?x=&lt;a&gt;", content)
            resolve(binary, plugins, [], exchange=check)
            return results
        for i, (go, rust) in enumerate(zip(run(GO), run(RUST), strict=True)):
            with self.subTest(method=methods[i//len(paths)], path=paths[i%len(paths)]):
                self.assertEqual(go, rust)

    def test_serve_mux_leading_lines(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        plugins = [sequence("main", "reject 3"), dict(type="http_server",
                   args=dict(listen=f"127.0.0.1:{port}", entries=[dict(path="/dns", exec="main")]))]
        def check(*_):
            for previous in ("first", "GET", "POST", "chunked", "trailers"):
                for prefix in (b"", b"\n", b"\r", b"\n\r", b"\r\r\n", b"\r"*4,
                               b"\r\n\r\n", b"\n\r\r\n", b"\n"*5, b"\r\n\r\r\n"):
                    start = b""
                    if previous in ("chunked", "trailers"):
                        last = b"X-Last: hi\r\n" if previous == "trailers" else b""
                        start = (b"POST /missing HTTP/1.1\r\nHost: localhost\r\n"
                                 b"Transfer-Encoding: chunked\r\n\r\n5\r\n /#<>\r\n0\r\n" + last + b"\r\n")
                    elif previous != "first":
                        start = previous.encode() + b" /missing HTTP/1.1\r\nHost: localhost\r\n\r\n"
                    with socket.create_connection(("127.0.0.1", port), timeout=3) as stream:
                        stream.sendall(start + prefix + b"GET /missing HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                        with stream.makefile("rb") as reader:
                            if start:
                                self.assertTrue(reader.readline().startswith(b"HTTP/1.1 404 "))
                                while reader.readline().strip():
                                    pass
                                self.assertEqual(reader.read(19), b"404 page not found\n")
                            allowed = 4 if previous in ("POST", "chunked", "trailers") else 0
                            code = 404 if len(prefix) <= allowed else 400
                            self.assertEqual(int(reader.readline().split()[1]), code, (previous, prefix))
        for binary in (GO, RUST):
            resolve(binary, plugins, [], exchange=check)

    def test_serve_mux_responses(self):
        paths = [
            "/missing", "/endpoint", "/dns", "/dns//foo", "/dir?a=1&bob=2", "/dir/",
            "/dir?", "/dir?p=%7C", "/dir//path%20a?x=%2F", "/bad%zz", "/a/../dns",
            "/no//exist", "/a%7Cb//dns?k=%2F", "/dns/..", "/a//x&y", "/dir?a='q'&b=a",
        ]
        cases = [(m, p) for m in ("GET", "HEAD", "POST", "PUT", "OPTIONS") for p in paths]
        def run(binary):
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]
            entries = [dict(path=path, exec="main") for path in ("/dir/", "/dns", "GET /endpoint")]
            plugins = [sequence("main", "reject 3"), dict(type="http_server",
                       args=dict(listen=f"127.0.0.1:{port}", entries=entries))]
            results = []
            def check(*_):
                for method, path in cases:
                    c = HTTPConnection("127.0.0.1", port, timeout=3)
                    try:
                        c.request(method, path)
                        r = c.getresponse()
                        keys = ["Allow", "Content-Type", "X-Content-Type-Options", "Location"]
                        keys.append("Content-Length")
                        results.append((r.status, [r.getheader(k) for k in keys], r.read()))
                    finally:
                        c.close()
                # net/http rejects invalid percent escapes before dispatch.
                # An earlier pipelined response must still arrive intact.
                for method in ("GET", "HEAD", "POST"):
                    with socket.create_connection(("127.0.0.1", port), timeout=3) as stream:
                        stream.sendall(b"GET /missing HTTP/1.1\r\nHost: localhost\r\n\r\n" +
                                       f"{method} /bad%zz HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
                        with stream.makefile("rb") as reader:
                            self.assertTrue(reader.readline().startswith(b"HTTP/1.1 404 "))
                            while reader.readline().strip():
                                pass
                            self.assertEqual(reader.read(19), b"404 page not found\n")
                            self.assertEqual(reader.read(), b"HTTP/1.1 400 Bad Request\r\n"
                                             b"Content-Type: text/plain; charset=utf-8\r\n"
                                             b"Connection: close\r\n\r\n400 Bad Request")
                # Split the headers and body to exercise the case where
                # routing completes before the POST body has arrived.
                for path, expected in [("/dir", 307), ("/missing", 404), ("/endpoint", 405)]:
                    c = HTTPConnection("127.0.0.1", port, timeout=3)
                    try:
                        c.putrequest("POST", path)
                        c.putheader("Content-Length", "23")
                        c.endheaders()
                        sock = c.sock
                        time.sleep(.02)
                        c.send(b"X" * 23)
                        first = c.getresponse()
                        self.assertEqual(first.status, expected)
                        first.read()
                        c.request("GET", "/missing")
                        second = c.getresponse()
                        self.assertEqual(second.status, 404)
                        self.assertEqual(second.read(), b"404 page not found\n")
                        self.assertIs(c.sock, sock)
                    finally:
                        c.close()
                for path, expect, close, code in [
                    ("/dir", "bogus", False, 417), ("/dns", "unsupported", False, 417),
                    ("/dir", "", False, 307), ("/dir", "100-Continue", False, 307),
                    ("/missing", "100-continue", False, 404), ("/endpoint", "", True, 405),
                ]:
                    c = HTTPConnection("127.0.0.1", port, timeout=2)
                    try:
                        c.putrequest("POST", path)
                        c.putheader("Content-Length", "23")
                        c.putheader("Expect", expect)
                        if close:
                            c.putheader("Connection", "close")
                        c.endheaders()
                        if not expect and not close:
                            c.send(b"X" * 23)
                        r = c.getresponse()
                        self.assertEqual((r.status, r.will_close), (code, bool(expect or close)))
                        r.read()
                    finally:
                        c.close()
                for method, path, code in [
                    ("OPTIONS", "*", 417), ("CONNECT", "/missing", 404),
                    ("CONNECT", "/dns", 400), ("POST", "/missing", 404),
                ]:
                    c = HTTPConnection("127.0.0.1", port, timeout=2)
                    try:
                        c.putrequest(method, path)
                        if method == "OPTIONS":
                            c.putheader("Expect", "bogus")
                        if method == "POST":
                            c.putheader("Connection", "keep-alive")
                            c.putheader("Connection", "close")
                            c.putheader("Content-Length", "23")
                        c.endheaders()
                        if method == "POST":
                            self.assertTrue(select.select([c.sock], [], [], .8)[0])
                        r = c.getresponse()
                        self.assertEqual((r.status, r.will_close), (code, True))
                        r.read()
                    finally:
                        c.close()
                with socket.create_connection(("127.0.0.1", port), timeout=2) as stream:
                    stream.sendall("GET /dir?x=é&y=1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode())
                    with HTTPResponse(stream) as r:
                        r.begin()
                        self.assertEqual(r.status, 307)
                        self.assertEqual(r.getheader("Location"), "/dir/?x=%c3%a9&y=1")
                        self.assertIn('href="/dir/?x=é&amp;y=1"'.encode(), r.read())
            resolve(binary, plugins, [], exchange=check)
            return results
        for case, expected, actual in zip(cases, run(GO), run(RUST), strict=True):
            with self.subTest(case=case):
                self.assertEqual(expected, actual)

    def test_serve_mux_path_bytes(self):
        packet = struct.pack("!6H", 13, 256, 1, 0, 0, 0) + b"\x03abc\0\0\1\0\1"
        def run(binary, patterned):
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]
            entries = [dict(path="/group/", exec="main")]
            if patterned:
                entries += [dict(path="POST /group/%FF", exec="opaque"),
                            dict(path="/group/{item}", exec="main")]
            plugins = [
                sequence("main",
                         dict(matches="string_exp url_path eq /group/�", exec="black_hole 192.0.2.1"),
                         dict(matches="has_resp", exec="accept"),
                         dict(matches="string_exp url_path regexp ^/group/��$", exec="black_hole 192.0.2.2"),
                         dict(matches="has_resp", exec="accept"),
                         dict(matches="string_exp url_path contains /inner/", exec="black_hole 192.0.2.3"),
                         dict(matches="has_resp", exec="accept"),
                         dict(matches="string_exp url_path prefix /group/", exec="black_hole 192.0.2.4")),
                sequence("opaque", "black_hole 192.0.2.5"),
                dict(type="http_server", args=dict(listen=f"127.0.0.1:{port}", entries=entries)),
            ]
            results = []
            def check(*_):
                c = HTTPConnection("127.0.0.1", port, timeout=3)
                try:
                    for path in ("/group/%FF", "/group/%ff", "/group/%E2%82", "/group/%EF%BF%BD",
                                 "/group/%E2%82%AC", "/group/%a0/inner/%aa", "/group//%a0", "/%ab"):
                        c.request("POST", path, packet, {"Content-Type": "application/dns-message"})
                        r = c.getresponse()
                        body = r.read()
                        results.append((r.status, r.getheader("Location"), body[-4:]))
                finally:
                    c.close()
            resolve(binary, plugins, [], exchange=check)
            return results
        for patterned in (False, True):
            with self.subTest(patterned=patterned):
                expected = run(GO, patterned)
                self.assertEqual([r[2][-1] for r in expected[:6]], [5 if patterned else 4]*2+[2, 1, 4, 3])
                self.assertEqual(run(RUST, patterned), expected)

    def test_serve_mux(self):
        wire = struct.pack("!6H", 13, 256, 1, 0, 0, 0) + b"\4test\0\0\1\0\1"
        def check(_, __):
            for host in [b"", b"Host: x\r\nHost: y\r\n", b"Host: x/y\r\n"]:
                with socket.create_connection(("127.0.0.1", port), timeout=2) as stream:
                    stream.sendall(b"GET /miss HTTP/1.1\r\n" + host + b"Connection: close\r\n\r\n")
                    with stream.makefile("rb") as src:
                        self.assertEqual(src.readline().split()[1], b"400")
            for method, path, host, expected in [
                ("OPTIONS", "*", "", (200, None, None)),
                ("POST", "/api/dns", "", 1),
                ("POST", "/api/other", "", 2),
                ("POST", "/api/a%2Fb", "", 2),
                ("GET", "/api/other", "", 3),
                ("POST", "/api/dns", "resolver.test:443", 4),
                ("POST", "/api/dns", "resolver.test]:443", 1),
                ("POST", "/api/dns", "[resolver.test:443", 1),
                ("POST", "/api/", "", 5),
                ("POST", "/api/nested/extra", "", 6),
                ("GET", "/legacy", "", (307, None, "/legacy/")),
                ("GET", "/legacy/", "", 7),
                ("POST", "/legacy", "", (405, "GET, HEAD", None)),
                ("PUT", "/api/other", "", (405, "GET, HEAD, POST", None)),
                ("GET", "/encoded/%7Btag%7D", "", 8),
                ("GET", "/miss", "", (404, None, None)),
                ("GET", "/bad%zz/../api", "", (400, None, None)),
                ("GET", "/a|b//dns?k=%2F", "", (307, None, "/a%7Cb/dns?k=%2F")),
                ("POST", "/empty/y/b", "", 9),
                ("POST", "/empty/x/b", "", 12),
                ("GET", "/forward/x/part", "", 14),
                ("GET", "/reverse/x/part", "", 16),
                ("GET", "/some/dyn", "", 10),
                ("GET", "/some/dyn", "other.test", 11),
                ("HEAD", "/api/other", "", (400, None, None)),
                ("POST", "/api", "", (307, None, "/api/")),
            ]:
                with self.subTest(method=method, path=path, host=host):
                    c = HTTPConnection("127.0.0.1", port, timeout=2)
                    headers = {"Content-Type":"application/dns-message", "Accept":"application/dns-message"}
                    if host:
                        headers["Host"] = host
                    if method == "GET" and isinstance(expected, int):
                        path += "?dns=" + base64.urlsafe_b64encode(wire).rstrip(b"=").decode()
                    try:
                        c.request(method, path, wire if method == "POST" else None, headers)
                        r = c.getresponse()
                        body = r.read()
                        if isinstance(expected, int):
                            self.assertEqual(r.status, 200)
                            self.assertEqual(body[-4:], bytes([192, 0, 2, expected]))
                        else:
                            self.assertEqual((r.status, r.getheader("Allow"), r.getheader("Location")), expected)
                    finally:
                        c.close()

        paths = ["POST /api/dns", "POST /api/{name}", "GET /api/{name}",
                 "resolver.test/api/{name}", "POST /api/{$}", "POST /api/{rest...}",
                 "GET /legacy/", "GET /encoded/%7Btag%7D", "/empty//b",
                 "GET /some/dyn", "other.test/{x}/dyn", "/empty/x/{y}",
                 "/forward//", "/forward/{x}/", "/reverse/{x}/", "/reverse//"]
        for binary in [GO, RUST]:
            with self.subTest(binary=binary):
                with socket.socket() as peer:
                    peer.bind(("127.0.0.1", 0))
                    port = peer.getsockname()[1]
                plugins = [sequence("main", "reject 3")]
                entries = []
                for i, path in enumerate(paths, 1):
                    plugins.append(sequence(f"entry{i}", f"black_hole 192.0.2.{i}"))
                    entries.append(dict(path=path, exec=f"entry{i}"))
                plugins.append(dict(type="http_server", args=dict(listen=f"127.0.0.1:{port}", entries=entries)))
                resolve(binary, plugins, [], exchange=check)

    def test_serve_mux_check(self):
        cases = [
            (False, ["/{x}/dns", "/dns/{x}"]),
            (False, ["/{x}", "/{y}"]),
            (False, ["/api/{name}/{name}"]),
            (False, ["/api/{bad-label}"]),
            (False, ["/a/{tail...}/b"]),
            (False, ["/a/{$}/b"]),
            (False, ["GET /a//b"]),
            (False, ["GET /{name}", "/a"]),
            (False, ["/a", "/%61"]),
            (False, ["/a//b", "/a/{x}/b"]),
            (True, ["/a//b", "/a/x/{y}"]),
            (True, ["/a//", "/a/{x}/"]),
            (True, ["/a/{x}/", "/a//"]),
            (True, ["GET /a", "HEAD /a", "POST /a"]),
            (True, ["/{路径}", "host.test/{x}", "/{rest...}"]),
            (True, ["/a/", "/a/{$}", "/a/{one}", "/a/b/"]),
        ]
        for valid, paths in cases:
            entries = [dict(path=p, exec="main") for p in paths]
            http = dict(type="http_server", args=dict(listen="127.0.0.1:5353", entries=entries))
            cfg = dict(plugins=[sequence("main", "reject 3"), http])
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "config.json"
                path.write_text(json.dumps(cfg))
                for binary in (GO, RUST):
                    proc = subprocess.run([binary, "config", "check", "-c", path],
                                          capture_output=True, env=ENV, timeout=3)
                    self.assertEqual(proc.returncode == 0, valid, (binary, paths, proc.stderr))

    def test_tls_servers(self):
        for binary in (GO, RUST):
            with self.subTest(server=binary):
                self.check_tls_servers(binary)

    def check_tls_servers(self, binary):
        with tempfile.TemporaryDirectory() as folder:
            cert, key = Path(folder) / "cert.pem", Path(folder) / "key.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                            "-subj", "/CN=resolver.test", "-addext", "subjectAltName=DNS:resolver.test,IP:127.0.0.1",
                            "-addext", "basicConstraints=critical,CA:FALSE",
                            "-days", "1", "-keyout", key, "-out", cert],
                           check=True, capture_output=True)
            env = dict(ENV, SSL_CERT_FILE=str(cert))
            with socket.socket() as tcp, socket.socket() as http:
                tcp.bind(("127.0.0.1", 0))
                http.bind(("127.0.0.1", 0))
                dot, doh = (sock.getsockname()[1] for sock in (tcp, http))
            cfg = Path(folder) / "server.yaml"
            tls = dict(cert=str(cert), key=str(key))
            cfg.write_text(json.dumps(dict(plugins=[
                sequence("main", dict(matches="string_exp server_name eq resolver.test",
                                      exec="black_hole 192.0.2.123 2001:db8::a")),
                dict(type="tcp_server", args=dict(listen=f"127.0.0.1:{dot}", entry="main", **tls)),
                dict(type="http_server", args=dict(listen=f"127.0.0.1:{doh}", idle_timeout=-1, **tls,
                    entries=[dict(path="/dns-query", exec="main"), dict(path="/group/", exec="main")]))])))
            server = subprocess.Popen([binary, "start", "-c", cfg], cwd=folder, env=env,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            try:
                for port in (dot, doh):
                    for _ in range(100):
                        if server.poll() is not None:
                            raise AssertionError(server.stderr.read())
                        try:
                            with socket.create_connection(("127.0.0.1", port), .2):
                                break
                        except OSError:
                            time.sleep(.01)
                ctx = ssl.create_default_context(cafile=str(cert))
                ctx.set_alpn_protocols(["h2", "http/1.1"])
                with socket.create_connection(("127.0.0.1", doh), 2) as raw:
                    with ctx.wrap_socket(raw, server_hostname="resolver.test") as tls_sock:
                        self.assertEqual(tls_sock.selected_alpn_protocol(), "h2")
                        tls_sock.settimeout(4)
                        tls_sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
                        # The server sends its SETTINGS first, then closes
                        # the connection if the client never sends its own.
                        start = time.monotonic()
                        frames = bytearray()
                        while chunk := tls_sock.recv(4096):
                            frames.extend(chunk)
                            self.assertLess(time.monotonic() - start, 4)
                        self.assertGreater(time.monotonic() - start, 1.5)
                        self.assertEqual(frames[3:4], b"\x04")
                # Minimal HTTP/2 client using uncompressed HPACK literals.
                # A malformed escaped path resets only its own stream.
                with socket.create_connection(("127.0.0.1", doh), 2) as raw:
                    with ctx.wrap_socket(raw, server_hostname="resolver.test") as sock:
                        self.assertEqual(sock.selected_alpn_protocol(), "h2")
                        def frame(kind, flags, stream, payload=b""):
                            return len(payload).to_bytes(3, "big") + struct.pack("!BBI", kind, flags, stream) + payload
                        def get(stream, path):
                            block = b"\x82\x87\x01\x0dresolver.test\x04" + bytes([len(path)]) + path
                            sock.sendall(frame(1, 5, stream, block))
                        sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0))
                        with sock.makefile("rb") as reader:
                            def reply(stream):
                                data = bytearray()
                                while True:
                                    header = reader.read(9)
                                    self.assertEqual(len(header), 9)
                                    kind, flags, sid = struct.unpack("!BBI", header[3:])
                                    body = reader.read(int.from_bytes(header[:3], "big"))
                                    if kind == 4 and not flags & 1:
                                        sock.sendall(frame(4, 1, 0))
                                    self.assertNotEqual(kind, 7, "unexpected GOAWAY")
                                    if sid != stream:
                                        continue
                                    if kind == 3:
                                        return ("reset", int.from_bytes(body, "big"))
                                    if kind == 0:
                                        data.extend(body)
                                    if kind in (0, 1) and flags & 1:
                                        return ("data", bytes(data))
                            get(1, b"/bad%zz")
                            self.assertEqual(reply(1), ("reset", 1))
                            get(3, b"/missing")
                            self.assertEqual(reply(3), ("data", b"404 page not found\n"))
                # Connect to the loopback socket using a trusted IP subject name.
                ctx.set_alpn_protocols(["http/1.1"])
                with socket.create_connection(("127.0.0.1", doh), 3) as raw:
                    with ctx.wrap_socket(raw, server_hostname="resolver.test", suppress_ragged_eofs=False) as sock:
                        self.assertEqual(sock.selected_alpn_protocol(), "http/1.1")
                        sock.sendall(b"GET /bad%zz HTTP/1.1\r\nHost: resolver.test\r\n\r\n")
                        with sock.makefile("rb") as reader:
                            self.assertEqual(reader.read(), b"HTTP/1.1 400 Bad Request\r\n"
                                             b"Content-Type: text/plain; charset=utf-8\r\n"
                                             b"Connection: close\r\n\r\n400 Bad Request")
                c = HTTPSConnection("127.0.0.1", doh, context=ctx, timeout=2)
                try:
                    for path, code, location in [
                        ("/group%2Fdns", 404, None), ("/group/%2Fdns", 400, None),
                        ("/group?keep=1", 307, "/group/?keep=1"),
                        ("/gr%6fup/dns", 400, None), ("/group//dns", 307, "/group/dns"),
                        ("/group/../dns-query", 307, "/dns-query"),
                    ]:
                        c.request("GET", path)
                        r = c.getresponse()
                        self.assertEqual((r.status, r.getheader("Location")), (code, location), path)
                        r.read()
                finally:
                    c.close()
                queries = [("local.test", 1), ("other.test", 28)] * 2
                for addr, port in [("tls://resolver.test", dot), ("tls+pipeline://resolver.test", dot),
                                   ("https://resolver.test/dns-query", doh)]:
                    with self.subTest(addr=addr):
                        up = dict(addr=addr, dial_addr=f"127.0.0.1:{port}")
                        plugins = [dict(type="forward", tag="main", args=dict(upstreams=[up]))]
                        expected = resolve(GO, plugins, queries, env)
                        self.assertEqual(resolve(RUST, plugins, queries, env), expected)
                        self.assertTrue(all(r[2] == 1 for r in expected))
            finally:
                server.terminate()
                server.wait(timeout=3)
                server.stderr.close()

    def test_hosts(self):
        with tempfile.TemporaryDirectory() as folder:
            text = Path(folder) / "hosts"
            text.write_text("domain:local.test 192.0.2.3\nlocal.test 192.0.2.4 # full\n")
            results = self.compare([
                dict(type="hosts", tag="h", args=dict(files=[str(text)], entries=[
                    "domain:... 192.0.2.9", "domain:..a.net 192.0.2.9",
                    "domain:test 192.0.2.1", "local.test 192.0.2.2",
                    "keyword:host 192.0.2.5", "regexp:^host[.]net$ 192.0.2.6",
                    "v6.test 2001:db8::1", "empty.test"])),
                sequence("main", "$h", dict(matches="!has_resp", exec="reject 3")),
            ], [("LOCAL.test", 1), ("child.local.test", 1), ("x.test", 1), ("xhost.net", 1),
                ("host.net", 1), ("host.test", 1), ("v6.test", 1), ("v6.test", 28),
                ("local.test", 28), ("x.test", 16), ("empty.test", 1), ("a.net", 1)])
            self.assertEqual([r[-1][1][-1] for r in results[:6]], [4, 3, 1, 5, 6, 1])
            self.assertEqual(results[0][-1][0][2], 10)
            self.assertEqual([r[3] for r in results[6:9]], [1, 0, 1])
            self.assertEqual([r[0] & 15 for r in results[9:]], [3, 3, 3])

    def test_string_exp_and_sleep(self):
        checks = ["url_path zl", "server_name zl", "$MOSDNS_TEST_MODE eq none compare",
                  "$MOSDNS_TEST_MODE prefix co", "$MOSDNS_TEST_MODE suffix re",
                  "$MOSDNS_TEST_MODE contains mpa", "$MOSDNS_TEST_MODE regexp ^c.*e$",
                  "$MOSDNS_MISSING_VALUE zl"]
        result = self.compare([
            dict(type="sleep", tag="wait", args=dict(duration=1)),
            sequence("main", "mark 4", "$wait", "sleep 1",
                     dict(matches=["mark 4"] + ["string_exp " + s for s in checks], exec="reject 3"),
                     "reject 5")
        ])
        self.assertEqual(result[0][0] & 15, 3)

    def test_control_flow(self):
        for op in ("jump child", "goto child", "$child"):
            for end in ("return", "accept", "reject 3", "goto other", "mark 4"):
                with self.subTest(op=op, end=end):
                    self.compare([
                        sequence("other", "reject 2"),
                        sequence("child", "black_hole 192.0.2.1", end),
                        sequence("main", op, "reject 5"),
                    ])

    def test_sequence_arguments(self):
        values = [
            "", "0", "-0", "+1", "-1", "1 28", "65535", "65536",
            "4294967295", "4294967296", "9223372036854775807", "-9223372036854775808",
            "9223372036854775808", "-9223372036854775809", "+", "0x1", "08", "1_0", "1.0", "text",
        ]
        cases = [(True, name, values) for name in ("qtype", "qclass", "rcode", "mark", "random")]
        cases += [(False, name, values) for name in ("mark", "ttl", "forward_edns0opt", "reject", "sleep")]
        cases.append((True, "random", [
            "nan", "NaN", "-NaN", "+NaN", "-inf", "Infinity", "+Infinity", "-Infinity",
            "-1e400", "1e9999", "1_0.0e-1", "0x1p0", "+0X_2p-1", "-0x1p-100000",
            "0x1p+1024", "0x1p-1075", "0x1.8p+0", "1_2.3_4", "0x_ffp1", ".2", "1.", "1.e4",
        ]))
        cases.append((False, "ttl", [
            "0-1", "1-0", "+1-2", "1-+2", "-1-0", "1-2-3", "1 - 2", "1-4294967296",
        ]))
        cases += [(True, name, ["", "extra"]) for name in (
            "qname", "cname", "client_ip", "resp_ip", "ptr_ip",
            "_true", "_false", "has_resp", "has_wanted_ans",
        )]
        cases += [(False, name, ["", "extra"]) for name in (
            "accept", "return", "drop_resp", "prefer_ipv4", "prefer_ipv6", "query_trace",
        )]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.yaml"
            for matcher, name, args in cases:
                for value in args:
                    expr = f"{name} {value}".rstrip()
                    step = dict(matches=expr, exec="reject 3") if matcher else dict(exec=expr)
                    path.write_text(json.dumps(dict(plugins=[sequence("main", step, "reject 5")])))
                    go, rust = (subprocess.run([binary, "config", "check", "-c", path],
                                               env=ENV, timeout=5, capture_output=True)
                                for binary in (GO, RUST))
                    self.assertIn(go.returncode, (0, 1), step)
                    self.assertEqual(rust.returncode, go.returncode, (step, go.stderr, rust.stderr))

    def test_sequence_separators(self):
        def steps():
            for sep in [" ", "  ", "\t", "\t ", "\n", "\u00a0", " \t", " \n", " \u00a0", "\u3000"]:
                for name, arg in [
                    ("qtype", "1"), ("!qtype", "1"), ("!", "qtype 1"), ("!  ", "qtype 1"),
                    ("qname", "test"), ("has_resp", "ignored"), ("$limit", "ignored"), ("env", "PATH"),
                ]:
                    yield dict(matches=name + sep + arg, exec="reject 3")
                for name, arg in [
                    ("reject", "3"), ("mark", "1"), ("accept", "ignored"), ("jump", "child"),
                    ("goto", "child a"), ("$child", "ignored"), ("$idle", "ignored"),
                    ("$_sleep_500ms", "ignored"),
                ]:
                    yield dict(exec=name + sep + arg)
            yield dict(matches="_true\textra", exec="reject 3")
            yield dict(matches="qtype 1\t28", exec="reject 3")

        providers = [
            dict(type="rate_limiter", tag="limit"),
            dict(type="sleep", tag="idle", args=dict(duration=0)),
            sequence("child", "reject 4"), sequence("child a", "reject 1"),
        ]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.yaml"
            for step in steps():
                cfg = dict(plugins=[*providers, sequence("main", step, "reject 5")])
                path.write_text(json.dumps(cfg, ensure_ascii=False))
                go, rust = (subprocess.run([binary, "config", "check", "-c", path],
                                           env=ENV, timeout=5, capture_output=True)
                            for binary in (GO, RUST))
                self.assertIn(go.returncode, (0, 1), step)
                self.assertEqual(rust.returncode, go.returncode, (step, go.stderr, rust.stderr))

        def run(binary):
            graphs = []

            def inspect(port):
                code, _, body = self.status_request(port, "/graph")
                self.assertEqual(code, 200)
                self.assertNotIn(b"ignored", body)
                self.assertIn(b"child a", body)
                graphs.append(json.loads(body))

            rules = sequence("main", "$idle ignored",
                             dict(matches=["$limit ignored", "qtype 1\t28"], exec="jump child a"),
                             dict(matches="! \tqtype 1\t28", exec="$child ignored"),
                             dict(matches="has_resp", exec="accept"), "reject 5")
            answers = resolve(binary, [*providers, rules], [("local.test", n) for n in (1, 28, 2)],
                              after=inspect, api_options={"status_details": True})
            self.assertEqual([x[0] & 15 for x in answers], [1, 1, 4])
            return graphs
        self.assertEqual(run(GO), run(RUST))

    def test_sequence_integer_sets(self):
        # Values outside the wire range never match, even when their low
        # bits equal the question type, class, or the current response code.
        sparse = " ".join(map(str, range(2, 65536, 1901)))
        dense = " ".join(map(str, range(65400, 65536, 2)))
        steps = [
            dict(matches="qname", exec="reject 1"),
            dict(matches="qtype -65535 65537", exec="reject 1"),
            dict(matches="qclass -65535 65537", exec="reject 1"),
            dict(matches=f"qtype {dense}", exec="reject 3"),
            dict(matches=f"qtype {sparse}", exec="reject 4"),
            dict(matches=["qtype +1 28", "qclass +1", "_true extra", "!_false extra",
                          "random 0x1p0", "random 1_0.0e-1", "!random -0x1p-100000",
                          "!random NaN", "random +Infinity", "!random -inf"],
                 exec="black_hole 192.0.2.1 2001:db8::1"),
            dict(matches="rcode -65536 65536", exec="reject 1"),
            dict(matches=["rcode -0", "has_resp ignored", "has_wanted_ans ignored"],
                 exec="accept ignored"),
            "reject 5",
        ]
        types = [1, 28, 2, 1903, 65400, 65401, 65534, 65535]
        answers = self.compare([sequence("main", *steps)], [("local.test", n) for n in types])
        self.assertEqual([a[0] & 15 for a in answers], [0, 0, 4, 4, 3, 5, 3, 5])
        answers = self.compare([
            sequence("child", "return ignored", "reject 1"),
            sequence("main", "jump child", "black_hole 192.0.2.1", "drop_resp ignored",
                     dict(matches="!has_resp", exec="reject -0"), "reject 1"),
        ])
        self.assertEqual(answers[0][0] & 15, 0)
        self.assertEqual(answers[0][2], 0)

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

    def test_cache_hit_replaced_before_return(self):
        # On a hit, a conditional accept may still fall through. A jump
        # may also resume the caller after the cache's last rule.
        for jump in (False, True):
            with self.subTest(jump=jump):
                steps = [dict(matches=["has_resp", "qtype 28"], exec="accept"),
                         dict(matches="resp_ip 192.0.2.2", exec="reject 3"),
                         dict(matches="has_resp", exec="black_hole 192.0.2.2"),
                         dict(matches="!has_resp", exec="black_hole 192.0.2.1")]
                results = self.compare([
                    dict(type="cache", tag="store", args=dict(size=1024)),
                    sequence("child", "$store"),
                    sequence("main", "jump child" if jump else "$store", *steps,
                             dict(matches="resp_ip 192.0.2.2", exec="ttl 60")),
                ], [("local.test", 1)] * 3)
                self.assertEqual([r[-1][1] for r in results[:2]],
                                 [socket.inet_aton(f"192.0.2.{n}") for n in (1, 2)])
                self.assertEqual([r[-1][0][2] for r in results[:2]], [300, 60])
                self.assertEqual(results[2][0] & 15, 3)

    def test_cache_across_jump(self):
        results = self.compare([
            sequence("child", "cache 1024", dict(matches="has_resp", exec="reject 3")),
            sequence("main", "jump child", "black_hole 192.0.2.1", "ttl 60"),
        ], [("local.test", 1)] * 2)
        self.assertEqual([r[0] & 15 for r in results], [0, 3])


if __name__ == "__main__":
    unittest.main()

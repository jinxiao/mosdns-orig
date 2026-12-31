"""Run against a built native binary on Linux. Uses only loopback sockets."""
import base64
import contextlib
import errno
import http.client
import os
import json
from pathlib import Path
import socket
import ssl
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
def listener_sockets(require_tcp=True):
    # An ephemeral UDP port may already be occupied by TCP (including
    # TIME_WAIT). Keep both sockets reserved through upstream setup.
    for attempt in range(32):
        with local_socket() as udp, socket.socket() as stream:
            if require_tcp:
                try:
                    stream.bind(udp.getsockname())
                except OSError as error:
                    if error.errno != errno.EADDRINUSE or attempt == 31:
                        raise
                    continue
            yield udp, stream
            return


@contextlib.contextmanager
def running(rules, upstream="", listen="127.0.0.1", limit=64, tcp=None, api=None, ca=None, workers=None, log=None):
    with listener_sockets(tcp is not None) as (probe, _):
        port = probe.getsockname()[1]
    extra = "" if tcp is None else f"""  - type: tcp_server
    args:
      listen: "{listen}:{port}"
      entry: main
{tcp}
"""
    with tempfile.TemporaryDirectory() as folder:
        config = Path(folder) / "test.yaml"
        top = f'api: {{http: "127.0.0.1:{api}", status: false}}\n' if api else ""
        if log:
            top += "log: " + json.dumps(log) + "\n"
        config.write_text(top + f"""plugins:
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
{extra}""")
        env = ENV if ca is None else dict(ENV, SSL_CERT_FILE=str(ca))
        if workers is not None:
            env = dict(env, MOSDNS_WORKERS=str(workers))
        p = subprocess.Popen([BINARY, "start", "-c", config], env=env, stderr=subprocess.PIPE)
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


def api_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def upstream_metrics(port, tag):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        conn.request("GET", "/metrics")
        resp = conn.getresponse()
        assert resp.status == 200
        result = {}
        for line in resp.read().decode().splitlines():
            if line.startswith("mosdns_forward_") and f'upstream="{tag}"' in line:
                name = line.split("{")[0].removeprefix("mosdns_forward_")
                result[name] = float(line.rsplit(" ", 1)[1])
        return result
    finally:
        conn.close()


class UDP(unittest.TestCase):
    def test_preference_warning_context(self):
        with tempfile.TemporaryDirectory() as folder, local_socket() as up, local_socket() as client:
            path = Path(folder) / "warnings.log"
            options = dict(file=str(path), format="json", level="warn")
            rules = "      - exec: prefer_ipv4\n      - exec: $up"
            with running(rules, forward(up, timeout=75), log=options) as port:
                client.sendto(query(41, qtype=28), ("127.0.0.1", port))
                self.assertEqual(client.recv(2048)[3] & 15, 2)
            events = [json.loads(line) for line in path.read_text().splitlines()]
            self.assertEqual(events[-1]["msg"], "signal received")
            self.assertEqual(events.pop()["signal"], "terminated")
            self.assertEqual(len({event["uqid"] for event in events}), 1)
            self.assertCountEqual([event["msg"] for event in events],
                                  ["upstream error", "upstream error", "reference query routine err", "entry err"])

    def test_file_logger_startup_and_drain(self):
        with tempfile.TemporaryDirectory() as folder, local_socket() as probe:
            config = Path(folder) / "config.json"
            log = Path(folder) / "activity.log"
            port = probe.getsockname()[1]
            probe.close()
            plugins = [
                dict(type="sequence", tag="main", args=[dict(exec="reject 3")]),
                dict(type="udp_server", tag="dns", args=dict(entry="main", listen=f"127.0.0.1:{port}"))]
            config.write_text(json.dumps(dict(
                plugins=plugins, log=dict(file=log.as_uri(), production=True,
                    buffer=dict(enabled=True, size=32, flush_interval="10s")))))
            subprocess.run([BINARY, "config", "check", "-c", config], capture_output=True,
                           check=True, timeout=3, env=ENV)
            self.assertFalse(log.exists())
            p = subprocess.Popen([BINARY, "start", "-c", config], stderr=subprocess.PIPE, env=ENV)
            try:
                self.assertIn(b"native UDP", p.stderr.readline())
                with local_socket() as client:
                    client.sendto(query(20), ("127.0.0.1", port))
                    self.assertEqual(client.recv(2048)[3] & 15, 3)
            finally:
                p.terminate()
                p.wait(timeout=3)
                p.stderr.close()
            self.assertEqual(p.returncode, 0)
            lines = [json.loads(line) for line in log.read_text().splitlines()]
            self.assertEqual(lines[0]["msg"], "main config loaded")
            self.assertEqual([e["logger"] for e in lines if e["msg"] == "udp server started"], ["dns"])
            self.assertEqual(lines[-1]["msg"], "all plugins were closed")
            self.assertEqual(log.stat().st_mode & 0o777, 0o600)

    def test_query_flags_and_extended_rcode_cache_isolation(self):
        rules = """      - exec: cache 512
      - matches: has_resp
        exec: accept
      - exec: $up"""
        with local_socket() as up, local_socket() as client, running(rules, forward(up)) as port:
            client.connect(("127.0.0.1", port))
            # First return BADVERS alongside a compressed A record. A
            # following ordinary query must still reach the upstream.
            client.send(query(10))
            data, addr = up.recvfrom(4096)
            answer = response(data)
            up.sendto(answer[:11] + bytes([1]) + answer[12:] +
                      bytes.fromhex("00002904b0010080000000"), addr)
            self.assertEqual(client.recv(4096)[-6], 1)
            for index, mask, address in [(2, 2, 7), (3, 1, 8), (-6, 1, 9), (2, 0, 2),
                                         (-6, 1, 10), (2, 4, 11)]:
                packet = bytearray(query(20+address))
                packet[index] ^= mask
                client.send(packet)
                data, addr = up.recvfrom(4096)
                self.assertEqual(data[index], packet[index])
                up.sendto(response(data)[:-1] + bytes([address]), addr)
                self.assertEqual(client.recv(4096)[-12], address)
            client.send(query(42))
            self.assertEqual(client.recv(4096)[-12], 2)

    def test_ecs_cache_skips_ambiguous_and_changed_subnets(self):
        first = bytes.fromhex("0008000700011800c00002")
        second = first[:-1] + b"\x03"
        for rule, offered, returned in [
            ("forward_edns0opt 8", first * 2, first),
            ("forward_edns0opt 8", first, second),
            ("forward_edns0opt 8", first, first * 2),
            ("forward_edns0opt 8", first[:7] + b"\x01" + first[8:], first),
            ("", b"", b""),
        ]:
            with self.subTest(rule=rule, offered=offered, returned=returned), \
                    local_socket() as up, local_socket() as client:
                plugins = forward(up) + """
  - tag: inner
    type: sequence
    args:
      - exec: ecs 192.0.2.8
      - exec: $up
  - tag: choose
    type: fallback
    args: {primary: inner, secondary: up}
"""
                rules = ("      - exec: " + rule + "\n" if rule else "") + """      - exec: cache 512
      - matches: has_resp
        exec: accept
      - exec: $choose"""
                with running(rules, plugins) as port:
                    for i in range(2):
                        query_data = query(3+i)
                        packet = query_data[:-2] + struct.pack("!H", len(offered)) + offered
                        client.sendto(packet, ("127.0.0.1", port))
                        data, addr = up.recvfrom(4096)
                        reply = response(data[:len(query_data)])
                        up.sendto(reply[:11] + b"\x01" + reply[12:] + query_data[-11:-2] +
                                  struct.pack("!H", len(returned)) + returned, addr)
                        self.assertEqual(client.recv(4096)[7], 1)

    def test_edns_subnets_do_not_share_outstanding_work(self):
        # Same DNS question, different effective ECS derived from client IP.
        rules = """      - exec: $ecs
      - exec: $up"""
        with local_socket() as up, local_socket() as one, socket.socket(type=socket.SOCK_DGRAM) as two:
            two.bind(("127.0.0.2", 0))
            two.settimeout(2)
            plugins = forward(up) + """
  - type: ecs_handler
    tag: ecs
    args: {send: true, mask4: 32}
"""
            with running(rules, plugins, workers=1) as port:
                for i, client in enumerate((one, two), 1):
                    client.sendto(query(i, edns=False), ("127.0.0.1", port))
                requests = [up.recvfrom(2048) for _ in range(2)]
                for data, addr in requests:
                    self.assertEqual(data[-12:-1], bytes.fromhex("00080008000120007f0000"))
                    body = response(data[:-12])
                    up.sendto(body[:-1] + data[-1:], addr)
                for i, client in enumerate((one, two), 1):
                    data = client.recv(2048)
                    self.assertEqual((data[1], data[11], data[-1]), (i, 0, i))

    def test_edns_oversize_keeps_complete_options(self):
        with local_socket() as up, local_socket() as client:
            rules = """      - exec: forward_edns0opt 65001
      - exec: $up"""
            with running(rules, forward(up)) as port:
                # 512-byte payload fits the question and OPT but not the A.
                packet = query(71)
                client.sendto(packet[:-8] + b"\x02\x00" + packet[-6:], ("127.0.0.1", port))
                request, addr = up.recvfrom(2048)
                reply = response(request)
                option = struct.pack("!HH", 65001, 467) + b"x" * 467
                up.sendto(reply[:11] + b"\x01" + reply[12:] + request[-11:-2] +
                          struct.pack("!H", len(option)) + option, addr)
                result = client.recv(2048)
                self.assertTrue(result[2] & 2)
                self.assertEqual((result[7], result[11]), (0, 1))
                self.assertTrue(result.endswith(option))
                self.assertLessEqual(len(result), 512)

    def test_fallback_standby_starts_before_threshold(self):
        with local_socket() as upstream, local_socket() as client:
            plugins = forward(upstream) + """
  - tag: primary
    type: sequence
    args:
      - exec: sleep 100
      - exec: reject 3
  - tag: choose
    type: fallback
    args: {primary: primary, secondary: up, threshold: 1500, always_standby: true}
"""
            with running("      - exec: $choose", plugins, limit=1) as port:
                client.sendto(query(44), ("127.0.0.1", port))
                data, addr = upstream.recvfrom(4096)
                upstream.sendto(response(data), addr)
                reply = client.recv(4096)
                self.assertEqual(reply[3] & 15, 3)

    def test_fallback_primary_timeout_starts_secondary(self):
        with local_socket() as upstream, local_socket() as client:
            plugins = forward(upstream, timeout=60) + """
  - tag: backup
    type: sequence
    args:
      - exec: black_hole 192.0.2.8
  - tag: choose
    type: fallback
    args: {primary: up, secondary: backup, threshold: 4000}
"""
            with running("      - exec: $choose", plugins, limit=1) as port:
                client.sendto(query(44, edns=False), ("127.0.0.1", port))
                upstream.recvfrom(4096)
                self.assertEqual(client.recv(4096)[-4:], socket.inet_aton("192.0.2.8"))

    def test_fallback_retains_original_working_directory(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "data").mkdir()
            (root / "data/test.yml").write_text("plugins: [{type: intentionally_unsupported}]\n")
            helper = root / "show-dir"
            helper.write_text('#!/bin/sh\nset -e\ntest -z "$MOSDNS_GO"\ntest "$2" = -d\ncd "$3"\npwd\n')
            helper.chmod(0o700)
            result = subprocess.run([BINARY, "start", "-d", "data", "-c", "test.yml"],
                                    env=dict(ENV, MOSDNS_GO=str(helper)), cwd=root,
                                    capture_output=True, text=True, timeout=3)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(Path(result.stdout.strip()), root / "data")

    def test_shutdown_saves_remaining_caches(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "last.gz"
            stores = f"""  - type: cache
    tag: first
    args: {{dump_file: "{folder}/missing/first.gz"}}
  - type: cache
    tag: last
    args: {{dump_file: "{path}"}}"""
            with running("      - exec: $first\n      - exec: $last", stores, workers=16):
                pass
            self.assertEqual(path.read_bytes()[:2], b"\x1f\x8b")

    def test_cache_periodic_dump(self):
        with tempfile.TemporaryDirectory() as folder, local_socket() as s:
            path = Path(folder) / "snap.gz"
            cache = f"""  - type: cache
    tag: store
    args:
      size: 4096
      dump_file: "{path}"
      dump_interval: 1"""
            rules = """      - exec: $store
      - matches: has_resp
        exec: accept
      - exec: black_hole 192.0.2.1"""
            with running(rules, cache) as port:
                for i in range(1024):
                    s.sendto(query(i, f"cache{i}".encode()), ("127.0.0.1", port))
                    self.assertEqual(s.recv(2048)[7], 1)
                end = time.monotonic() + 4
                while not path.exists() and time.monotonic() < end:
                    time.sleep(.05)
                self.assertEqual(path.read_bytes()[:2], b"\x1f\x8b")
                self.assertEqual(path.stat().st_mode & 0o077, 0)
            with running(rules.replace("192.0.2.1", "192.0.2.2"), cache) as port:
                for i in (0, 511, 1023, 1100):
                    s.sendto(query(i, f"cache{i}".encode()), ("127.0.0.1", port))
                    self.assertEqual(s.recv(2048)[-12], 1 if i < 1024 else 2)

    def test_redirect_decimal_wire(self):
        provider=r"""  - tag: rewrite
    type: redirect
    args: {rules: ['test d\101st.local']}"""
        with running("      - exec: $rewrite\n      - exec: black_hole 192.0.2.1",provider) as port,local_socket() as client:
            client.sendto(query(32),("127.0.0.1",port))
            self.assertIn(b"\x04dest\x05local\x00",client.recv(2048))

    def test_redirected_forward_with_inner_and_outer_cache(self):
        with local_socket() as up, local_socket() as client:
            plugins=forward(up,timeout=150)+"""  - tag: change
    type: redirect
    args: {rules: ["from destination"]}
  - tag: inner
    type: cache
    args: {size: 1024}"""
            rules="""      - exec: cache 1024
      - matches: has_resp
        exec: accept
      - exec: $change
      - exec: $inner
      - matches: has_resp
        exec: accept
      - exec: $up"""
            with running(rules,plugins) as port:
                client.connect(("127.0.0.1",port))
                for i, name in enumerate([b"from",b"from",b"destination"]):
                    sent=query(i,name)
                    client.send(sent)
                    if i==0:
                        packet,addr=up.recvfrom(2048)
                        self.assertEqual(packet[12:-11],query(i,b"destination")[12:-11])
                        up.sendto(response(packet),addr)
                    reply=client.recv(2048)
                    self.assertEqual(reply[12:len(sent)-11],sent[12:-11])
                    self.assertEqual(reply[7], 2 if i<2 else 1)
                    self.assertEqual(reply[-15:-11],bytes([192,0,2,2]))
                    if i==0:
                        pos=len(sent)-11
                        self.assertEqual(struct.unpack_from("!HHI",reply,pos+2),(5,1,1))
                        self.assertEqual(reply[pos+12:pos+25],b"\x0bdestination\0")
                up.settimeout(.1)
                with self.assertRaises(socket.timeout):
                    up.recv(2048)

    def test_cache_partitions_opt_and_subnet(self):
        rules = """      - exec: cache 1024
      - matches: has_resp
        exec: accept
      - exec: $up"""
        with local_socket() as up, running(rules, forward(up)) as port, local_socket() as s:
            s.connect(("127.0.0.1", port))
            bare = query(71, edns=False)
            plain = bare[:11] + b"\x01" + bare[12:] + bytes.fromhex("0000290200000000000000")
            options = bytes.fromhex("0008000700011800c00002")
            ecs = plain[:-2] + struct.pack("!H", len(options)) + options
            for packet, miss in [(bare, True), (plain, False), (query(73), True),
                                 (ecs, True), (ecs, True), (bare, False)]:
                s.send(packet)
                if miss:
                    request, addr = up.recvfrom(2048)
                    up.sendto(response(request), addr)
                result = s.recv(2048)
                self.assertEqual((result[:2], result[7], result[11]), (packet[:2], 1, packet[11]))
                if packet[11]:
                    self.assertEqual(result[-4], 128 if packet == query(73) else 0)
            # Unsolicited upstream ECS must not enter a plain cache.
            for i in range(2):
                s.send(query(81+i, name=b"unsolicited", edns=False))
                request, addr = up.recvfrom(2048)
                reply = response(request)
                up.sendto(reply[:11] + b"\x01" + reply[12:] +
                          bytes.fromhex("00002904b000000000000b") + options, addr)
                result = s.recv(2048)
                self.assertEqual((result[7], result[11]), (1, 0))
            up.settimeout(.1)
            with self.assertRaises(socket.timeout):
                up.recv(2048)

    def test_http_service(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            addr = probe.getsockname()
        provider = f"""  - tag: answer
    type: sequence
    args:
      - matches: ["client_ip 192.0.2.1", "string_exp url_path eq /group/sub"]
        exec: reject 3
      - exec: reject 5
  - tag: host
    type: sequence
    args:
      - exec: black_hole 192.0.2.1
  - type: http_server
    args:
      listen: "127.0.0.1:{addr[1]}"
      src_ip_header: X-Forwarded-For
      entries:
        - path: /group/
          exec: answer
        - path: /group/dns-query
          exec: host"""
        with running("      - exec: reject", provider), contextlib.closing(http.client.HTTPConnection(*addr, timeout=3)) as c:
            packet = query(55)
            wire = base64.urlsafe_b64encode(packet).decode().rstrip("=")
            media = "application/dns-message"
            headers = {"Accept": media, "X-Forwarded-For": "192.0.2.1, 127.0.0.1"}
            for path, expected in [("/group/sub", 3), ("/group/other", 5), ("/group/dns-query", 0)]:
                c.request("GET", path + "?dns=" + wire, headers=headers)
                r = c.getresponse()
                self.assertEqual((r.status, r.getheader("Content-Type")), (200, media))
                data = r.read()
                self.assertEqual((data[1], data[3] & 15), (55, expected))
                if expected == 0:
                    self.assertEqual(data[-15:-11], bytes([192, 0, 2, 1]))
            c.request("POST", "/group/sub", packet, {"Content-Type": media})
            r = c.getresponse()
            self.assertEqual((r.status, r.read()[3] & 15), (200, 5))
            for method, path, hdrs, data, status in [
                ("POST", "/group/sub", {}, packet, 400),
                ("POST", "/group/sub", {"Content-Type": media}, b"bad", 400),
                ("GET", "/group/sub", headers, None, 400),
                ("GET", "/group/sub?dns=!invalid", headers, None, 400),
                ("GET", "/group/sub?dns&dns="+wire, headers, None, 400),
                ("GET", "/group/sub?dns="+wire, {}, None, 400),
                ("GET", "/group/sub?dns="+wire, {"Accept": media, "X-Forwarded-For": "bad"}, None, 400),
                ("GET", "/other?dns="+wire, headers, None, 404),
                ("PUT", "/group/sub", {}, None, 400),
            ]:
                c.request(method, path, data, hdrs)
                r = c.getresponse()
                self.assertEqual(r.status, status, r.read())

    def test_http_example_and_read_timeout(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            addr = probe.getsockname()
        example = (Path(__file__).resolve().parents[1] / "examples/http.yaml").read_text()
        provider = example.split("plugins:\n", 1)[1].replace(":8053", f":{addr[1]}")
        with running("      - exec: reject", provider):
            with contextlib.closing(http.client.HTTPConnection(*addr, timeout=3)) as c:
                for i in range(2):
                    c.request("POST", "/dns-query", query(i), {"Content-Type": "application/dns-message"})
                    r = c.getresponse()
                    self.assertEqual((r.status, r.read()[-15:-11]), (200, bytes([192, 0, 2, 1])))
                    if not i:
                        before = c.sock
                        time.sleep(1.1)
                        self.assertIs(c.sock, before)
            with socket.create_connection(addr, 3) as slow:
                slow.sendall(b"GET /dns-query HTTP/1.1\r\n")
                self.assertEqual(slow.recv(1), b"")

    def test_http_disconnect_shared_lookup(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            addr = probe.getsockname()
        with local_socket() as up, local_socket() as s:
            provider = forward(up, timeout=1500) + f"""  - type: http_server
    args:
      listen: "127.0.0.1:{addr[1]}"
      entries: [{{path: /dns-query, exec: up}}]"""
            with running("      - exec: $up", provider) as port:
                c = http.client.HTTPConnection(*addr, timeout=2)
                c.request("POST", "/dns-query", query(21), {"Content-Type": "application/dns-message"})
                packet, client = up.recvfrom(2048)
                s.sendto(query(22), ("127.0.0.1", port))
                time.sleep(.05)
                c.close()
                time.sleep(.05)
                up.sendto(response(packet), client)
                data = s.recv(2048)
                self.assertEqual((data[1], data[3] & 15, data[7]), (22, 0, 1))
                up.settimeout(.1)
                with self.assertRaises(socket.timeout):
                    up.recv(2048)

    def test_upstream_pipeline(self):
        with socket.socket() as server, local_socket() as client:
            server.bind(("127.0.0.1", 0))
            server.settimeout(3)
            server.listen()
            provider = f"""  - tag: up
    type: forward
    args:
      timeout_ms: 2000
      upstreams:
        - addr: "tcp://127.0.0.1:{server.getsockname()[1]}"
          enable_pipeline: true
          idle_timeout: 1"""
            with running("      - exec: $up", provider, limit=128) as port:
                for i in range(65):
                    client.sendto(query(i, f"q{i}".encode()), ("127.0.0.1", port))
                with contextlib.ExitStack() as stack:
                    conns = [stack.enter_context(server.accept()[0]) for _ in range(2)]
                    for conn in conns:
                        conn.settimeout(3)
                    readers = [stack.enter_context(c.makefile("rb", buffering=0)) for c in conns]
                    # A later TCP connect may complete first.
                    import select
                    received = [[], []]
                    for _ in range(65):
                        active = readers.index(select.select(readers, [], [], 3)[0][0])
                        received[active].append(read_reply(readers[active]))
                    self.assertEqual(sorted(map(len, received)), [1, 64])
                    for conn, packets in zip(conns, received):
                        self.assertEqual(len(set(p[:2] for p in packets)), len(packets))
                        for packet in reversed(packets):
                            conn.sendall(frame(response(packet)))
                        conn.sendall(frame(response(packets[0])))  # duplicate
                    ids = set()
                    for _ in range(65):
                        data = client.recv(2048)
                        i = data[1]
                        ids.add(i)
                        self.assertEqual((data[3] & 15, data[7]), (0, 1))
                        self.assertEqual(data[12:12+data[12]+1], bytes([len(str(i))+1])+f"q{i}".encode())
                    self.assertEqual(ids, set(range(65)))
                    for r in readers:
                        self.assertEqual(r.read(1), b"")

    def test_pipeline_stalled_tls_dial(self):
        with socket.socket() as server, local_socket() as client:
            server.bind(("127.0.0.1", 0))
            server.settimeout(3)
            server.listen()
            provider = f"""  - tag: up
    type: forward
    args:
      timeout_ms: 250
      upstreams:
        - addr: "tls+pipeline://127.0.0.1:{server.getsockname()[1]}" """
            with running("      - exec: $up", provider, limit=1) as port:
                client.sendto(query(10), ("127.0.0.1", port))
                with server.accept()[0] as conn:
                    conn.settimeout(1)
                    self.assertTrue(conn.recv(8192))
                    self.assertEqual(client.recv(2048)[3] & 15, 2)
                    while conn.recv(8192):
                        pass  # EOF before the independent 5-second dial timeout

    def test_pipeline_late_and_partial(self):
        with socket.socket() as server, local_socket() as client:
            server.bind(("127.0.0.1", 0))
            server.settimeout(3)
            server.listen()
            provider = f"""  - tag: up
    type: forward
    args:
      timeout_ms: 500
      upstreams:
        - addr: "tcp+pipeline://127.0.0.1:{server.getsockname()[1]}" """
            with running("      - exec: $up", provider) as port:
                dest = ("127.0.0.1", port)
                client.sendto(query(4, b"late"), dest)
                with server.accept()[0] as conn, conn.makefile("rb") as reader:
                    conn.settimeout(3)
                    late = read_reply(reader)
                    time.sleep(.2)
                    client.sendto(query(5, b"original"), dest)
                    first = read_reply(reader)
                    self.assertNotEqual(first[:2], late[:2])
                    conn.sendall(frame(response(late))[:1])
                    self.assertEqual(client.recv(2048)[3] & 15, 2)
                    client.sendto(query(6, b"next"), dest)
                    with server.accept()[0] as new, new.makefile("rb") as new_reader:
                        new.settimeout(3)
                        second = read_reply(new_reader)
                        conn.sendall(frame(response(late))[1:] + frame(response(first)))
                        new.sendall(frame(response(second)))
                        results = [client.recv(2048) for _ in range(2)]
                        self.assertEqual({(r[1], r[3] & 15) for r in results}, {(5, 0), (6, 0)})
                        self.assertEqual(reader.read(1), b"")

    def test_pipeline_canceled_race_reuses_connection(self):
        with socket.socket() as server, local_socket() as up, local_socket() as client:
            server.bind(("127.0.0.1", 0))
            server.settimeout(3)
            server.listen()
            provider = f"""  - tag: up
    type: forward
    args:
      concurrent: 2
      timeout_ms: 2000
      upstreams:
        - addr: "tcp+pipeline://127.0.0.1:{server.getsockname()[1]}"
        - addr: "127.0.0.1:{up.getsockname()[1]}" """
            with running("      - exec: $up", provider) as port:
                dest = ("127.0.0.1", port)
                client.sendto(query(1, b"race"), dest)
                with server.accept()[0] as conn, conn.makefile("rb") as reader:
                    conn.settimeout(3)
                    losing = read_reply(reader)
                    packet, addr = up.recvfrom(2048)
                    up.sendto(response(packet), addr)
                    self.assertEqual(client.recv(2048)[1], 1)
                    client.sendto(query(2, b"next"), dest)
                    first = read_reply(reader)
                    conn.sendall(frame(response(losing)) + frame(response(first))[:1])
                    client.sendto(query(3, b"last"), dest)
                    second = read_reply(reader)
                    conn.sendall(frame(response(first))[1:] + frame(response(second)))
                    results = [client.recv(2048) for _ in range(2)]
                    self.assertEqual({(r[1], r[3] & 15) for r in results}, {(2, 0), (3, 0)})

    def test_upstream_addresses(self):
        with local_socket() as first, local_socket() as second, local_socket() as s:
            a, b = [f"127.0.0.1:{sock.getsockname()[1]}" for sock in (first, second)]
            for targets in (f'["{a}", "{a}", "{b}"]', f'"{a}, {b}"'):
                provider = f"""  - tag: up
    type: forward
    args:
      timeout_ms: 600
      upstreams:
        - addr: udp://example.test
          dial_addr: {targets}"""
                with running("      - exec: $up", provider) as port:
                    for i, sock in enumerate((first, second, first)):
                        s.sendto(query(50+i), ("127.0.0.1", port))
                        packet, client = sock.recvfrom(2048)
                        if i == 2:  # leave the first connection unanswered
                            packet, client = second.recvfrom(2048)
                            sock = second
                        sock.sendto(response(packet, flags=0x8183 if i == 1 else 0x8180), client)
                        data = s.recv(2048)
                        self.assertEqual((data[1], data[3] & 15), (50+i, 3 if i == 1 else 0))

    def test_stalled_doh_handshake(self):
        with socket.socket() as server, local_socket() as s:
            server.bind(("127.0.0.1", 0))
            server.settimeout(5)
            server.listen()
            provider = f"""  - tag: up
    type: forward
    args:
      upstreams:
        - addr: "https://127.0.0.1:{server.getsockname()[1]}/dns-query" """
            with running("      - exec: $up", provider) as port:
                s.settimeout(5)
                start = time.monotonic()
                s.sendto(query(7), ("127.0.0.1", port))
                with server.accept()[0]:
                    self.assertEqual(s.recv(2048)[3] & 15, 2)
                    self.assertLess(time.monotonic() - start, 4.7)
                    self.assertGreater(time.monotonic() - start, 2.5)

    def test_encrypted_upstreams(self):
        with tempfile.TemporaryDirectory() as folder, socket.socket() as server, local_socket() as s:
            cert, key = Path(folder) / "cert.pem", Path(folder) / "key.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                            "-subj", "/CN=resolver.test", "-addext", "subjectAltName=DNS:resolver.test",
                            "-addext", "basicConstraints=critical,CA:FALSE",
                            "-days", "1", "-keyout", key, "-out", cert],
                           check=True, capture_output=True)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            names = []
            ctx.set_servername_callback(lambda sock, name, context: names.append(name))
            server.bind(("127.0.0.1", 0))
            server.settimeout(3)
            server.listen()
            dial = f"127.0.0.1:{server.getsockname()[1]}"
            for scheme in ("tls", "https"):
                suffix = "/dns-query?key=a%26b&%64ns=old&key=2" if scheme == "https" else ""
                provider = f"""  - tag: up
    type: forward
    args:
      timeout_ms: 1800
      upstreams:
        - addr: "{scheme}://resolver.test{suffix}"
          dial_addr: "{dial}" """
                def ask(i):
                    s.sendto(query(i), ("127.0.0.1", port))
                logfile = Path(folder) / (scheme + ".log")
                log = dict(file=str(logfile), format="json")
                with running("      - exec: $up", provider, ca=cert, log=log) as port:
                    ask(1)
                    with server.accept()[0] as raw:
                        raw.settimeout(3)
                        with ctx.wrap_socket(raw, server_side=True) as conn, conn.makefile("rb") as reader:
                            self.assertEqual(names[-1], "resolver.test")
                            for i in ((1, 9, 2, 3) if scheme == "https" else (1, 2, 3)):
                                if i != 1:
                                    ask(i)
                                if scheme == "https":
                                    method, url, version = reader.readline().strip().split()
                                    headers = http.client.parse_headers(reader)
                                    self.assertEqual((method, headers["host"], headers["accept"]),
                                                     (b"GET", "resolver.test", "application/dns-message"))
                                    prefix, encoded = url.split(b"dns=")
                                    self.assertEqual(prefix, b"/dns-query?key=a%26b&key=2&")
                                    packet = base64.urlsafe_b64decode(encoded+b"==")
                                    self.assertEqual(packet[:2], b"\0\0")
                                else:
                                    packet = read_reply(reader)
                                self.assertEqual(packet[12:-11], query(i)[12:-11])
                                if i == 9:
                                    conn.sendall(b"HTTP/1.1 503 Busy\r\nContent-Length: 4\r\n\r\n")
                                    time.sleep(.05)
                                    conn.sendall(b"busy")
                                    self.assertEqual(s.recv(2048)[3] & 15, 2)
                                    continue  # next request reuses this TLS connection
                                reply = response(packet)
                                if i == 3:
                                    reply = bytes([reply[0] ^ 1]) + reply[1:]
                                if scheme == "https":
                                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n"
                                                 b"Content-Length: %d\r\n\r\n" % len(reply) + reply)
                                else:
                                    conn.sendall(frame(reply))
                                data = s.recv(2048)
                                self.assertEqual((data[1], data[3] & 15), (i, 2 if i == 3 else 0))
                # The physical IP is reachable, but the certificate must still
                # be valid for the logical upstream hostname.
                with running("      - exec: $up", provider.replace("resolver.test", "wrong.test"), ca=cert, log=log) as port:
                    ask(4)
                    with server.accept()[0] as raw:
                        raw.settimeout(3)
                        with self.assertRaises(ssl.SSLError):
                            ctx.wrap_socket(raw, server_side=True)
                    self.assertEqual(s.recv(2048)[3] & 15, 2)

                text = logfile.read_text()
                self.assertNotIn("a%26b", text)
                self.assertNotIn("busy", text)
                self.assertNotIn("dns-query", text)
                errors = [v["error"] for v in map(json.loads, text.splitlines()) if v["msg"] == "upstream error"]
                self.assertIn("TLS certificate verification failed", errors, scheme)
                self.assertIn("invalid DNS message", errors)
                if scheme == "https":
                    self.assertIn("HTTP status 503", errors)

    def test_forwards_report_refused_connection(self):
        for scheme in ("tcp", "tcp+pipeline"):
            with self.subTest(scheme=scheme), tempfile.TemporaryDirectory() as folder, \
                    socket.socket() as closed, local_socket() as client:
                closed.bind(("127.0.0.1", 0))
                logfile = Path(folder) / "tcp.log"
                provider = forward(closed).replace('addr: "', f'addr: "{scheme}://')
                with running("      - exec: $up", provider, log=dict(file=str(logfile), format="json")) as port:
                    client.sendto(query(55), ("127.0.0.1", port))
                    self.assertEqual(client.recv(2048)[3] & 15, 2)
                self.assertIn("connection refused", logfile.read_text())

    def test_go_text_suffix_boundaries(self):
        provider = """  - type: domain_set
    tag: sites
    args:
      exps: [example.test]"""
        for match in ("$sites", "example.test"):
            rules = f"""      - matches: qname {match}
        exec: reject 3
      - exec: reject 5"""
            with running(rules, provider) as port, local_socket() as udp:
                for label, expected in [(b"\x01\xff\x07example", 3),
                                        (b"\x03a.b\x07example", 3), (b"\x09a.example", 3)]:
                    packet = struct.pack("!6H", 13, 256, 1, 0, 0, 0) + label + b"\x04test\0"
                    udp.sendto(packet + struct.pack("!HH", 1, 1), ("127.0.0.1", port))
                    self.assertEqual(udp.recv(2048)[3] & 15, expected)

    def test_sleep_yields(self):
        rules = """      - matches: qname delay
        exec: $_sleep_500ms
      - exec: reject 3"""
        with running(rules) as port, local_socket() as s:
            start = time.monotonic()
            for i, name in enumerate((b"delay", b"immediate")):
                s.sendto(query(i, name), ("127.0.0.1", port))
            self.assertEqual(s.recv(2048)[1], 1)
            self.assertEqual(s.recv(2048)[1], 0)
            self.assertGreaterEqual(time.monotonic()-start, .45)

    def test_hosts_records(self):
        provider = """  - type: hosts
    tag: local
    args:
      entries: ["test 192.0.2.1 192.0.2.2"]"""
        with running("      - exec: $local", provider) as port, local_socket() as s:
            for qt in [1, 28]:
                packet = query(qt, qtype=qt)
                s.sendto(packet, ("127.0.0.1", port))
                data = s.recv(2048)
                self.assertEqual(data[-11:], bytes.fromhex("00002904b0000080000000"))
                payload = data[len(packet)-11:-11]
                if qt == 1:
                    self.assertEqual(payload, b"".join(
                        struct.pack("!HHHIH4B", 0xc00c, 1, 1, 10, 4, 192, 0, 2, n)
                        for n in [1, 2]))
                else:
                    self.assertEqual(struct.unpack_from("!HHH", data, 6), (0, 1, 1))
                    self.assertEqual(struct.unpack_from("!HHHIH", payload), (0xc00c, 6, 1, 300, len(payload)-12))
                    self.assertEqual(payload[12:-20], b"\x07fake-ns\x06mosdns\x04fake\x04root\0"
                                     b"\x09fake-mbox\x06mosdns\x04fake\x04root\0")
                    self.assertEqual(struct.unpack("!5I", payload[-20:]), (2021110400, 1800, 900, 604800, 86400))

    def test_rule_reload(self):
        with tempfile.TemporaryDirectory() as folder:
            names = Path(folder) / "names"
            ips = Path(folder) / "ips"
            extra = Path(folder) / "extra"
            extra.write_text("")
            names.write_text("")
            ips.write_text("127.0.0.1\n")
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                api = probe.getsockname()[1]
            providers = f"""  - type: domain_set
    tag: names
    args:
      files: ["", "{names}", "{extra}"]
      manual_reload: true
  - type: domain_set
    tag: parent
    args: {{sets: [names]}}
  - type: ip_set
    tag: ips
    args:
      files: ["", "{ips}"]
      manual_reload: true
      auto_reload: true
      reload_interval: 1"""
            rules = """      - matches: ["qname $parent", "client_ip $ips"]
        exec: reject 3
      - exec: reject 5"""
            def reload(tag, expected, method="POST"):
                with contextlib.closing(http.client.HTTPConnection("127.0.0.1", api, timeout=3)) as c:
                    c.request(method, f"/plugins/{tag}/reload")
                    r = c.getresponse()
                    body = r.read()
                    self.assertEqual(r.status, expected, body)
                    if expected == 200:
                        self.assertTrue(body.startswith(
                            f"Invalid request {method} /plugins/{tag}/reload\n".encode()))

            with running(rules, providers, api=api) as port, local_socket() as s:
                def check(expected, wait=False):
                    end = time.monotonic() + 4
                    while True:
                        s.sendto(query(7), ("127.0.0.1", port))
                        code = s.recv(2048)[3] & 15
                        if code == expected or not wait or time.monotonic() >= end:
                            self.assertEqual(code, expected)
                            return
                        time.sleep(.05)

                check(5)
                names.write_text("test\n")
                reload("parent", 200)
                reload("names", 200, "GET")
                check(5)
                reload("names", 204)
                check(3)
                before = names.stat()
                names.write_text("next\n")
                os.utime(names, ns=(before.st_atime_ns, before.st_mtime_ns))
                reload("names", 204)  # unchanged file identity, size and mtime
                check(5)
                names.write_text("test\n")
                extra.write_text("regexp:[")
                reload("names", 500)
                check(5)
                extra.write_text("")
                reload("names", 204)
                check(3)
                ips.write_text("127.0.0.2\ninvalid\n")
                reload("ips", 500)
                check(3)
                replacement = Path(folder) / "new"
                replacement.write_text("127.0.0.2\n")
                replacement.replace(ips)
                check(5, wait=True)
                before = ips.stat()
                replacement.write_text("127.0.0.1\n")
                os.utime(replacement, ns=(before.st_atime_ns, before.st_mtime_ns))
                replacement.replace(ips)
                check(3, wait=True)  # only the inode changed
                names.write_text("")
                reload("names", 204)
                check(5)

    def test_geo_reload(self):
        with tempfile.TemporaryDirectory() as folder, local_socket() as s:
            db = Path(folder) / "geoip.dat"
            db.write_bytes(bytes.fromhex("0a0e0a02636e12080a047f0000011020"))
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                api = probe.getsockname()[1]
            providers = f"""  - type: ip_set
    tag: geo
    args:
      geoip: [{{file: "{db}", tags: [cn]}}]
      manual_reload: true"""
            rules = """      - matches: client_ip $geo
        exec: reject 3
      - exec: reject 5"""
            with running(rules, providers, api=api) as port:
                for wire, status, code in [("", 500, 3), ("0a0e0a02636e12080a047f0000021020", 204, 5)]:
                    db.write_bytes(bytes.fromhex(wire))
                    with contextlib.closing(http.client.HTTPConnection("127.0.0.1", api, timeout=3)) as c:
                        c.request("POST", "/plugins/geo/reload")
                        self.assertEqual(c.getresponse().status, status)
                    s.sendto(query(2), ("127.0.0.1", port))
                    self.assertEqual(s.recv(2048)[3] & 15, code)

    def test_bad_data_sets(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "rules.dat"
            cfg = Path(folder) / "test.yaml"
            for kind, tag, wire in [
                ("geosite", "cn", "0a80"),
                ("geosite", "cn", "0a80200a02636e"),
                ("geosite", "cn", "0a060a02636e127f"),
                ("geosite", "cn", "0a040a02636e"),
                ("geosite", "cn", "0a0b0a02636e1205080112015b"),
                ("geoip", "cn", "0a060a02636e1801"),
                ("geoip", "cn", "0a0e0a02636e12080a04c00002001021"),
                ("geoip", "cn@ads", "0a0e0a02636e12080a04c00002001018"),
            ]:
                path.write_bytes(bytes.fromhex(wire))
                cfg.write_text(json.dumps(dict(plugins=[
                    dict(type="domain_set" if kind == "geosite" else "ip_set", tag="geo",
                         args={kind: [dict(file=str(path), tags=[tag])]}),
                    dict(type="sequence", tag="main", args=[dict(exec="reject")]),
                    dict(type="udp_server", args=dict(entry="main"))])))
                result = subprocess.run([BINARY, "config", "check", "-c", cfg], env=ENV,
                                        capture_output=True, timeout=3)
                self.assertEqual(result.returncode, 1, (kind, wire, result.stderr))

    def test_client_address_on_udp_and_tcp(self):
        rules = """      - matches: client_ip 127.0.0.1
        exec: reject 3
      - exec: reject 5"""
        for listen in ("0.0.0.0", ""):
            with running(rules, listen=listen, tcp="") as port, local_socket() as udp:
                addr = ("127.0.0.2", port)
                udp.sendto(query(11), addr)
                self.assertEqual(udp.recv(2048)[3] & 15, 3)
                with socket.create_connection(addr, 2, source_address=("127.0.0.1", 0)) as s:
                    s.sendall(frame(query(12)))
                    with s.makefile("rb") as reader:
                        self.assertEqual(read_reply(reader)[3] & 15, 3)
                with socket.create_connection(addr, 2, source_address=("127.0.0.3", 0)) as s:
                    s.sendall(frame(query(13)))
                    with s.makefile("rb") as reader:
                        self.assertEqual(read_reply(reader)[3] & 15, 5)

    def test_cname_response_matching(self):
        rules = """      - exec: $up
      - matches: cname full:alias.test full:a+b.test full:\\255.test
        exec: reject 3"""
        with local_socket() as up, running(rules, forward(up)) as port, local_socket() as s:
            for i, target in enumerate((b"alias", b"other", b"a+b", b"\xff")):
                s.sendto(query(i), ("127.0.0.1", port))
                packet, peer = up.recvfrom(2048)
                rdata = bytes([len(target)]) + target + bytes([192, 12])
                data = (packet[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + packet[12:-11] +
                        struct.pack("!HHHIH", 0xc00c, 5, 1, 30, len(rdata)) + rdata)
                up.sendto(data, peer)
                self.assertEqual(s.recv(2048)[3] & 15, 0 if i == 1 else 3)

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
                    self.assertEqual(d[:4], bytes.fromhex("004d8193" if kind == 16 else "004d8190"))
                    self.assertEqual(d[-11:], bytes.fromhex("00002904b0000080000000"))
                    self.assertEqual(d[7], int(kind != 16))
                s.send(query(78, b"nottest", edns=False))
                self.assertEqual(s.recv(512)[3] & 15, 3)

    def test_leading_cache_metrics_and_refresh(self):
        cache = """  - tag: store
    type: cache
    args: {size: 1024, lazy_cache_ttl: 30}
"""
        rules = """      - exec: $store
      - matches: has_resp
        exec: accept
      - exec: $up"""
        api = api_port()
        with local_socket() as up, running(rules, cache + forward(up, timeout=3000), api=api) as port, local_socket() as s:
            s.connect(("127.0.0.1", port))
            s.send(query(1))
            first, peer = up.recvfrom(2048)
            up.sendto(response(first, ttl=1), peer)
            self.assertEqual(s.recv(2048)[-15:-11], bytes([192, 0, 2, 2]))
            time.sleep(1.1)
            for ident in range(2, 6):
                s.send(query(ident))
                reply = s.recv(2048)
                self.assertEqual(reply[:2], struct.pack("!H", ident))
                self.assertEqual(reply[-15:-11], bytes([192, 0, 2, 2]))
                self.assertEqual(struct.unpack("!I", reply[-21:-17])[0], 5)
            refresh, peer = up.recvfrom(2048)
            up.sendto(response(refresh, ttl=60)[:-1] + b"\x09", peer)
            deadline = time.monotonic() + 2
            count = 5
            while True:
                count += 1
                s.send(query(count))
                reply = s.recv(2048)
                if reply[-15:-11] == bytes([192, 0, 2, 9]):
                    break
                self.assertLess(time.monotonic(), deadline)
                time.sleep(.01)
            up.settimeout(.10)
            with self.assertRaises(socket.timeout):
                up.recv(2048)
            conn = http.client.HTTPConnection("127.0.0.1", api, timeout=2)
            try:
                conn.request("GET", "/metrics")
                lines = conn.getresponse().read().decode().splitlines()
                metrics = {line.split("{")[0]: float(line.rsplit(" ", 1)[1]) for line in lines
                           if line.startswith("mosdns_cache_") and 'tag="store"' in line}
                self.assertEqual(metrics["mosdns_cache_query_total"], count)
                self.assertEqual(metrics["mosdns_cache_hit_total"], count-1)
                self.assertEqual(metrics["mosdns_cache_lazy_hit_total"], count-2)
            finally:
                conn.close()

    def test_lazy_refresh_after_jump(self):
        rules = """      - exec: mark 7
      - exec: jump checked
      - matches: mark 7
        exec: $up
      - exec: ttl 1-25"""
        cache = """  - tag: store
    type: cache
    args: {size: 1024, lazy_cache_ttl: 15}
  - tag: checked
    type: sequence
    args:
      - exec: $store
      - matches: has_resp
        exec: accept
"""
        with local_socket() as up, running(rules, cache+forward(up, timeout=450), limit=1) as port, local_socket() as s:
            s.connect(("127.0.0.1", port))
            s.send(query(1))
            packet, peer = up.recvfrom(2048)
            up.sendto(response(packet, ttl=1), peer)
            self.assertEqual(s.recv(2048)[-15:-11], bytes([192, 0, 2, 2]))
            time.sleep(1.1)
            for i in range(2, 18):
                s.send(query(i))
            ids = set()
            for _ in range(16):
                reply = s.recv(2048)
                ids.add(reply[1])
                self.assertEqual(reply[-15:-11], bytes([192, 0, 2, 2]))
                self.assertEqual(struct.unpack("!I", reply[-21:-17])[0], 5)
            self.assertEqual(ids, set(range(2, 18)))
            up.recvfrom(2048)  # simulate failed refresh
            # A blocked refresh cannot occupy the only foreground slot.
            s.send(query(20, b"another"))
            packet, peer = up.recvfrom(2048)
            self.assertIn(b"another", packet)
            up.sendto(response(packet), peer)
            self.assertEqual(s.recv(2048)[3] & 15, 0)
            up.settimeout(.12)
            with self.assertRaises(socket.timeout):
                up.recv(2048)
            time.sleep(.45)
            up.settimeout(2)
            s.send(query(21))
            self.assertEqual(s.recv(2048)[-15:-11], bytes([192, 0, 2, 2]))
            packet, peer = up.recvfrom(2048)
            up.sendto(response(packet, ttl=60)[:-1] + b"\x09", peer)
            end = time.monotonic() + 2
            while True:
                s.send(query(22))
                reply = s.recv(2048)
                if reply[-15:-11] == bytes([192, 0, 2, 9]):
                    break
                self.assertLess(time.monotonic(), end)
                time.sleep(.01)
            self.assertEqual(struct.unpack("!I", reply[-21:-17])[0], 25)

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

    def test_udp_reuse_discards_duplicate_reply(self):
        with local_socket() as up, running("      - exec: $up", forward(up)) as port, local_socket() as s:
            s.connect(("127.0.0.1", port))
            s.send(query(1))
            old, peer = up.recvfrom(2048)
            up.sendto(response(old), peer)
            self.assertEqual(s.recv(2048)[1], 1)
            s.send(query(2))
            new, peer2 = up.recvfrom(2048)
            self.assertEqual(peer2, peer)
            self.assertNotEqual(old[:2], new[:2])
            up.sendto(response(old, flags=0x8183), peer2)
            up.sendto(response(new), peer2)
            d = s.recv(2048)
            self.assertEqual((d[1], d[3] & 15), (2, 0))

    def test_tcp_upstream_reuse_reconnect_and_idle_close(self):
        with socket.socket() as up, local_socket() as s:
            up.bind(("127.0.0.1", 0))
            up.listen()
            up.settimeout(3)
            rules = f"""  - tag: up
    type: forward
    args:
      upstreams:
        - addr: "tcp://127.0.0.1:{up.getsockname()[1]}"
          idle_timeout: 1
"""
            with running("      - exec: $up", rules) as port:
                s.connect(("127.0.0.1", port))
                s.send(query(1))
                c, _ = up.accept()
                with c, c.makefile("rb") as reader:
                    c.settimeout(2)
                    first = read_reply(reader)
                    c.sendall(frame(response(first)))
                    self.assertEqual(s.recv(2048)[1], 1)
                    s.send(query(2))
                    second = read_reply(reader)
                    self.assertNotEqual(first[:2], second[:2])
                    c.sendall(frame(response(second)))
                    self.assertEqual(s.recv(2048)[1], 2)
                s.send(query(3))
                c, _ = up.accept()
                with c, c.makefile("rb") as reader:
                    c.settimeout(3)
                    c.sendall(frame(response(read_reply(reader))))
                    self.assertEqual(s.recv(2048)[1], 3)
                    self.assertEqual(reader.read(1), b"")

    def test_truncated_response_uses_tcp(self):
        with listener_sockets() as (up, tcp), local_socket() as client:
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

    @unittest.skipUnless(sys.platform == "linux", "Linux wildcard destination information")
    def test_wildcard_datagram_bursts(self):
        rules = """      - matches: qname full:slow
        exec: sleep 5
      - exec: black_hole 192.0.2.55"""
        with running(rules, listen="0.0.0.0", workers=1) as port, contextlib.ExitStack() as clients:
            v4 = clients.enter_context(local_socket())
            destinations = [(v4, "127.0.0.1"), (v4, "127.0.0.2"), (v4, "127.0.0.3")]
            if socket.has_ipv6 and socket.has_dualstack_ipv6():
                v6 = clients.enter_context(socket.socket(socket.AF_INET6, socket.SOCK_DGRAM))
                v6.settimeout(2)
                destinations.append((v6, "::1"))
            pending = {s: {} for s, _ in destinations}
            for i in range(96):
                client, host = destinations[i % len(destinations)]
                wire = query(i, b"slow" if i % 5 == 0 else f"packet{i}".encode())
                pending[client][i] = (host, wire[12:-11])
                if i % 7 == 0:
                    client.sendto(wire[:-2], (host, port))
                    client.sendto(b"", (host, port))
                if i in (11, 42):
                    option = struct.pack("!HH", 65001, 64000) + bytes(64000)
                    wire = wire[:-2] + struct.pack("!H", len(option)) + option
                client.sendto(wire, (host, port))
            for client, expected in pending.items():
                while expected:
                    reply, source = client.recvfrom(4096)
                    key, flags, qd, an, ns, ar = struct.unpack_from("!6H", reply)
                    self.assertIn(key, expected)
                    host, question = expected.pop(key)
                    self.assertEqual(source[:2], (host, port))
                    self.assertEqual((flags, qd, an, ns, ar), (0x8190, 1, 1, 0, 1))
                    self.assertEqual(reply[12:12+len(question)], question)
                    self.assertEqual(reply[-15:-11], socket.inet_aton("192.0.2.55"))

    def test_bound_datagram_bursts(self):
        rules = """      - matches: qname full:slow
        exec: sleep 5
      - exec: black_hole 192.0.2.55"""
        cases = [(socket.AF_INET, "127.0.0.1", "127.0.0.1")]
        if socket.has_ipv6:
            cases.append((socket.AF_INET6, "[::1]", "::1"))
        for family, listen, host in cases:
            with self.subTest(host=host), running(rules, listen=listen, workers=1) as port, \
                    contextlib.ExitStack() as clients:
                sockets = [clients.enter_context(socket.socket(family, socket.SOCK_DGRAM))
                           for _ in range(4)]
                for client in sockets:
                    client.settimeout(2)
                    client.connect((host, port))
                expected = [{} for _ in sockets]
                for i in range(67):
                    index = i % len(sockets)
                    client = sockets[index]
                    wire = query(i, b"slow" if i % 5 == 0 else f"n{i}".encode())
                    expected[index][i] = wire[12:-11]
                    if i % 7 == 0:
                        client.send(wire[:-2])  # A malformed datagram must not lose its neighbors.
                    if i in (15, 32):
                        option = struct.pack("!HH", 65001, 64000) + bytes(64000)
                        wire = wire[:-2] + struct.pack("!H", len(option)) + option
                    client.send(wire)
                for client, outstanding in zip(sockets, expected):
                    while outstanding:
                        reply = client.recv(4096)
                        key, flags, qd, an, ns, ar = struct.unpack_from("!6H", reply)
                        self.assertEqual((flags, qd, an, ns, ar), (0x8190, 1, 1, 0, 1))
                        self.assertIn(key, outstanding)
                        question = outstanding.pop(key)
                        self.assertEqual(reply[12:12+len(question)], question)
                        self.assertEqual(reply[-15:-11], socket.inet_aton("192.0.2.55"))

    @unittest.skipUnless(socket.has_ipv6, "no IPv6")
    def test_ipv6(self):
        with running("      - exec: black_hole 2001:db8::1", listen="[::]") as port:
            with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as client:
                client.settimeout(2)
                client.sendto(query(5, qtype=28), ("::1", port))
                d = client.recv(2048)
                self.assertEqual(d[1], 5)
                self.assertIn(socket.inet_pton(socket.AF_INET6, "2001:db8::1"), d)

    def test_client_buckets_shared_by_tcp_and_udp(self):
        rules = """      - matches: "!$limit"
        exec: reject 5
      - exec: black_hole 192.0.2.1"""
        for mask, expected in [(24, 5), (32, 0)]:
            provider = f"""  - type: rate_limiter
    tag: limit
    args: {{qps: 0.01, burst: 1, mask4: {mask}}}"""
            with running(rules, provider, tcp="") as port, local_socket() as s:
                dest = ("127.0.0.1", port)
                s.sendto(query(1), dest)
                self.assertEqual(s.recv(2048)[7], 1)
                for addr, code in [("127.0.0.2", expected), ("127.0.0.1", 5)]:
                    with socket.create_connection(dest, 2, source_address=(addr, 0)) as tcp:
                        with tcp.makefile("rb") as reader:
                            tcp.sendall(frame(query(2)))
                            self.assertEqual(read_reply(reader)[3] & 15, code)

    def test_health_ejection_and_recovery(self):
        with local_socket() as a, local_socket() as b, local_socket() as client:
            forwarder = f"""  - tag: up
    type: forward
    args:
      strategy: round_robin
      timeout_ms: 150
      health_check: {{enabled: true, failure_threshold: 1, interval_ms: 500, timeout_ms: 400, domain: probe.test}}
      upstreams:
        - {{tag: a, addr: "127.0.0.1:{a.getsockname()[1]}"}}
        - {{tag: b, addr: "127.0.0.1:{b.getsockname()[1]}"}}"""
            rules = """      - matches: qname full:only
        exec: $up a
      - matches: "!has_resp"
        exec: $up a b a"""
            api = api_port()
            with running(rules, forwarder, api=api) as port:
                client.connect(("127.0.0.1", port))
                client.send(query(1, b"only"))
                self.assertEqual(a.recv(2048)[12:17], b"\x04only")
                self.assertEqual(client.recv(2048)[3] & 15, 2)
                self.assertEqual(upstream_metrics(api, "a")["healthy"], 0)
                # All members in the single-tag subset were ejected. A
                # different subset shares the outage and must skip a.
                client.send(query(2, b"only"))
                self.assertEqual(client.recv(2048)[3] & 15, 2)
                for i in (3, 4):
                    client.send(query(i))
                    packet, addr = b.recvfrom(2048)
                    b.sendto(response(packet), addr)
                    self.assertEqual(client.recv(2048)[7], 1)
                probe, addr = a.recvfrom(2048)
                self.assertEqual(probe[2:], bytes.fromhex("01000001000000000000") +
                                 b"\x05probe\x04test\x00\x00\x01\x00\x01")
                # Any valid DNS response proves reachability, including SERVFAIL.
                a.sendto(probe[:2] + b"\x81\x82" + probe[4:], addr)
                time.sleep(.05)
                client.send(query(5, b"only"))
                packet, addr = a.recvfrom(2048)
                a.sendto(response(packet), addr)
                self.assertEqual(client.recv(2048)[7], 1)

                stats = upstream_metrics(api, "a")
                self.assertEqual(stats["healthy"], 1)
                self.assertEqual(stats["query_total"], 2)  # Exclude probe.
                self.assertEqual(stats["timeout_total"], 1)
                self.assertEqual(stats["err_total"], 1)

    def test_tagged_round_robin_rotation(self):
        with local_socket() as first, local_socket() as last, local_socket() as s:
            forwarder = f"""  - tag: up
    type: forward
    args:
      strategy: round_robin
      upstreams:
        - {{tag: a, addr: "127.0.0.1:{first.getsockname()[1]}"}}
        - {{tag: b, addr: "127.0.0.1:{last.getsockname()[1]}"}}"""
            rules = """      - matches: qname full:special
        exec: $up b b a
      - matches: "!has_resp"
        exec: $up b a"""
            with running(rules, forwarder) as port:
                s.connect(("127.0.0.1", port))
                for i, expected in enumerate((last, last, first, first, last, last)):
                    s.send(query(i, b"special" if i % 2 else b"test"))
                    packet, addr = expected.recvfrom(2048)
                    expected.sendto(response(packet), addr)
                    self.assertEqual(s.recv(2048)[7], 1)

    def test_health_race_cancellation(self):
        opts = """      concurrent: 2
      health_check: {enabled: true, failure_threshold: 1, interval_ms: 5000}"""
        api = api_port()
        with local_socket() as a, local_socket() as b, local_socket() as client:
            providers = forward(a, b, options=opts)
            for name, sock in [("slow", a), ("fast", b)]:
                addr = f'"127.0.0.1:{sock.getsockname()[1]}"'
                providers = providers.replace(addr, addr + "\n          tag: " + name)
            with running("      - exec: $up", providers, api=api) as port:
                client.connect(("127.0.0.1", port))
                for i in range(4):
                    client.send(query(i))
                    a.recv(2048)
                    request, addr = b.recvfrom(2048)
                    b.sendto(response(request), addr)
                    self.assertEqual(client.recv(2048)[7], 1)
                end = time.monotonic() + 2
                while True:
                    slow = upstream_metrics(api, "slow")
                    if slow["canceled_total"] == 4 or time.monotonic() > end:
                        break
                    time.sleep(.01)
                self.assertEqual(slow["query_total"], 4)
                self.assertEqual(slow["canceled_total"], 4)
                self.assertEqual(slow["err_total"], 0)
                self.assertEqual(slow["thread"], 0)
                self.assertEqual(slow["conn_opened_total"], 4)
                self.assertEqual(slow["conn_closed_total"], 4)
                fast = upstream_metrics(api, "fast")
                self.assertEqual(fast["conn_opened_total"], 1)
                self.assertEqual(fast["conn_closed_total"], 0)
                self.assertEqual(fast["response_latency_millisecond_count"], 4)

    def test_extended_rcode_race_and_health(self):
        options = """      concurrent: 2
      health_check: {enabled: true, failure_threshold: 1, interval_ms: 5000}"""
        with local_socket() as a, local_socket() as b, local_socket() as client, running(
                "      - exec: $up", forward(a, b, options=options, timeout=400)) as port:
            client.connect(("127.0.0.1", port))
            for edns in (False, True, True):
                client.send(query(10, edns=edns))
                first, addr = a.recvfrom(2048)
                second, other = b.recvfrom(2048)
                # BADVERS has the same low four bits as NOERROR.
                a.sendto(first[:2] + b"\x81\x80" + first[4:-6] + b"\x01" + first[-5:], addr)
                time.sleep(.02)
                b.sendto(response(second), other)
                self.assertEqual(client.recv(2048)[7], 1)

    def test_extended_rcode_reject(self):
        with running("      - exec: reject 4095", tcp="") as port, local_socket() as client:
            addr = ("127.0.0.1", port)
            client.sendto(query(1), addr)
            result = client.recv(2048)
            self.assertEqual((result[-6], result[3] & 15), (255, 15))
            client.settimeout(.15)
            client.sendto(query(2, edns=False), addr)
            with self.assertRaises(socket.timeout):
                client.recv(2048)
            with socket.create_connection(addr, 2) as tcp:
                tcp.sendall(frame(query(3, edns=False)))
                self.assertEqual(tcp.recv(2), b"")

    def test_health_retry_and_failed_probe(self):
        opts = """      strategy: round_robin
      retries: 2
      health_check: {enabled: true, failure_threshold: 1, interval_ms: 200, timeout_ms: 100}"""
        with local_socket() as up, local_socket() as client, running(
                "      - exec: $up", forward(up, options=opts, timeout=450)) as port:
            client.connect(("127.0.0.1", port))
            client.send(query(1))
            self.assertEqual(up.recv(2048)[12:17], b"\x04test")
            self.assertEqual(client.recv(2048)[3] & 15, 2)
            # No retry to the ejected target. The default probe is root A.
            for _ in range(2):
                probe, addr = up.recvfrom(2048)
                self.assertEqual(probe[12:], bytes.fromhex("0000010001"))
            up.sendto(probe[:2] + b"\x81\x80" + probe[4:], addr)
            time.sleep(.05)
            client.send(query(2))
            packet, addr = up.recvfrom(2048)
            up.sendto(response(packet), addr)
            self.assertEqual(client.recv(2048)[7], 1)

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


def frame(data):
    return struct.pack("!H", len(data)) + data


def read_reply(reader):
    def exact(size):
        data = bytearray()
        while len(data) < size:
            chunk = reader.read(size - len(data))
            if not chunk:
                raise AssertionError("partial response")
            data.extend(chunk)
        return bytes(data)
    n, = struct.unpack("!H", exact(2))
    return exact(n)


class TCP(unittest.TestCase):
    def test_udp_truncation_then_tcp_same_cache(self):
        ips = " ".join(f"192.0.2.{i}" for i in range(1, 101))
        rules = f"""      - exec: cache 100
      - matches: has_resp
        exec: accept
      - exec: black_hole {ips}"""
        with running(rules, tcp="") as port, local_socket() as udp:
            addr = ("127.0.0.1", port)
            with socket.create_connection(addr, 2) as stream, stream.makefile("rb") as reader:
                for edns in (False, True):
                    udp.sendto(query(9, edns=edns), addr)
                    truncated = udp.recv(4096)
                    self.assertTrue(truncated[2] & 2)
                    self.assertEqual(truncated[7], 74 if edns else 30)
                    self.assertLessEqual(len(truncated), 1232 if edns else 512)
                    stream.sendall(frame(query(10, edns=edns)))
                    data = read_reply(reader)
                    self.assertEqual((data[1], data[2] & 2, data[7]), (10, 0, 100))
                    self.assertIn(bytes([192, 0, 2, 100]), data)
                    udp.sendto(query(11, edns=edns), addr)
                    self.assertTrue(udp.recv(4096)[2] & 2)

    def test_pipeline_partial_frame_and_out_of_order(self):
        rules = """      - matches: qname full:slow
        exec: $up
      - matches: "!has_resp"
        exec: black_hole 192.0.2.1"""
        with local_socket() as up, running(rules, forward(up, timeout=1500), tcp="") as port:
            with socket.create_connection(("127.0.0.1", port), 2) as s, s.makefile("rb") as reader:
                third = frame(query(3))
                s.sendall(frame(query(1, b"slow")) + frame(query(2)) + third[:5])
                packet, peer = up.recvfrom(2048)
                self.assertEqual(read_reply(reader)[1], 2)
                up.sendto(response(packet), peer)
                self.assertEqual(read_reply(reader)[1], 1)
                s.sendall(third[5:])
                self.assertEqual(read_reply(reader)[1], 3)

    def test_pipeline_backpressure(self):
        with local_socket() as up, running("      - exec: $up", forward(up, timeout=2500), tcp="") as port:
            with socket.create_connection(("127.0.0.1", port), 3) as s, s.makefile("rb") as reader:
                s.sendall(b"".join(frame(query(i, str(i).encode())) for i in range(40)))
                first = [up.recvfrom(2048) for _ in range(32)]
                up.settimeout(.1)
                with self.assertRaises(TimeoutError):
                    up.recvfrom(2048)
                up.settimeout(2)
                for packet, peer in first:
                    up.sendto(response(packet), peer)
                for _ in range(8):
                    packet, peer = up.recvfrom(2048)
                    up.sendto(response(packet), peer)
                replies = [read_reply(reader) for _ in range(40)]
                self.assertEqual({(d[1], d[7]) for d in replies}, {(i, 1) for i in range(40)})

    def test_disconnect_does_not_cancel_other_clients(self):
        with local_socket() as up, running("      - exec: $up", forward(up), tcp="") as port:
            addr = ("127.0.0.1", port)
            with local_socket() as udp:
                with socket.create_connection(addr, 2) as s:
                    s.sendall(frame(query(6)))
                    packet, peer = up.recvfrom(2048)
                    udp.sendto(query(7), addr)
                    time.sleep(.05)
                time.sleep(.05)
                up.sendto(response(packet), peer)
                reply = udp.recv(2048)
                self.assertEqual((reply[1], reply[3] & 15, reply[7]), (7, 0, 1))

    def test_inflight_is_not_idle(self):
        with local_socket() as up, running("      - exec: $up", forward(up, timeout=2500),
                                           tcp="      idle_timeout: 1") as port:
            with socket.create_connection(("127.0.0.1", port), 3) as s, s.makefile("rb") as reader:
                s.sendall(frame(query(8)))
                packet, peer = up.recvfrom(2048)
                time.sleep(1.15)
                up.sendto(response(packet), peer)
                self.assertEqual(read_reply(reader)[1], 8)

    def test_idle_and_bad_length(self):
        with running("      - exec: reject 3", tcp="      idle_timeout: 1") as port:
            addr = ("127.0.0.1", port)
            with socket.create_connection(addr, 3) as s:
                s.sendall(b"\0\0")
                self.assertEqual(s.recv(1), b"")
            with socket.create_connection(addr, 3) as s, s.makefile("rb") as reader:
                s.sendall(frame(query(4)))
                self.assertEqual(read_reply(reader)[3] & 15, 3)
                self.assertEqual(reader.read(1), b"")

    def test_dns_over_tls(self):
        with tempfile.TemporaryDirectory() as folder:
            cert, key = Path(folder) / "cert.pem", Path(folder) / "key.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                            "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                            "-days", "1", "-keyout", key, "-out", cert],
                           check=True, capture_output=True)
            context = ssl.create_default_context(cafile=str(cert))
            rules = """      - matches: string_exp server_name eq localhost
        exec: reject 3
      - exec: reject 5"""
            with running(rules, tcp=f"      cert: {cert}\n      key: {key}") as port:
                for name, code in [("localhost", 3), ("LoCaLhOsT", 5)]:
                    with socket.create_connection(("127.0.0.1", port), 3) as raw:
                        with context.wrap_socket(raw, server_hostname=name) as tls:
                            tls.sendall(frame(query(5)))
                            with tls.makefile("rb") as reader:
                                data = read_reply(reader)
                                self.assertEqual((data[1], data[3] & 15), (5, code))


if __name__ == "__main__":
    unittest.main()

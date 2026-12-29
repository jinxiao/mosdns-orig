"""Run via tests/testdata/netfilter in a fresh Linux network namespace."""
import errno
import os
import socket
import struct
import sys

from parity import GO, RUST, resolve, sequence

mode = os.environ.get("MOSDNS_TEST_ISOLATED")
routes = len(sys.argv) == 4 and sys.argv[1] == "--routes"
expected = {"lo", "uplink0", "uplink1"} if routes else {"lo"}
if (not __debug__ or mode not in ("go", "rust") or GO == RUST
        or not os.readlink("/proc/self/fd/3").startswith("net:[")
        or os.path.samestat(os.fstat(3), os.stat("/proc/self/ns/net"))
        or {name for _, name in socket.if_nameindex()} != expected):
    raise SystemExit("Run the netfilter test driver, not this file directly.")

binary = GO if mode == "go" else RUST
if routes:
    for protocol, port in zip(("udp", "tcp"), sys.argv[2:]):
        for device, override in [("", ""), ("uplink1", ""), ("uplink1", "uplink0"), ("uplink0", "uplink1")]:
            dest = dict(addr=f"{protocol}://198.51.100.53:{int(port)}", bind_to_device=override)
            target = dict(type="forward", tag="up", args=dict(timeout_ms=1000,
                          bind_to_device=device, upstreams=[dest]))
            answer = resolve(binary, [target, sequence("main", "$up")], [("test", 1)])
            assert answer[0][0] == 0x8183, (mode, protocol, device, override, answer)
    sys.exit(0)

rules = sequence("main", "black_hole 192.0.2.44 2001:db8:1::44",
                 "ipset ips4,inet,24 ips6,inet6,64",
                 "nftset inet,dns,host4,ipv4_addr,32 inet,dns,host6,ipv6_addr,128",
                 "nftset inet,dns,prefix4,ipv4_addr,24 inet,dns,prefix6,ipv6_addr,64")
results = resolve(binary, [rules], [("test", 1), ("test", 28)] * 2)
for index, (flags, qd, an, ns, ar, answer) in enumerate(results):
    assert (flags, qd, an, ns, ar) == (0x8180, 1, 1, 0, 0), results
    ip = (socket.inet_aton("192.0.2.44") if index % 2 == 0
          else socket.inet_pton(socket.AF_INET6, "2001:db8:1::44"))
    assert answer == ((1 if index % 2 == 0 else 28, 1, 300, len(ip)), ip), answer

# A successful ipset send can be followed by a kernel rejection. Go
# continues the sequence in that case. nftset instead reports an error.
for action in ("ipset missing4,inet,24 missing6,inet6,64",
               "nftset inet,dns,missing4,ipv4_addr,24 inet,dns,missing6,ipv6_addr,64"):
    rules = sequence("main", "black_hole 192.0.2.45 2001:db8:1::45", action, "ttl 99")
    results = resolve(binary, [rules], [("test", 1), ("test", 28)] * 2)
    print(mode, action.split()[0], "missing set", results)
    for index, (flags, qd, an, ns, ar, answer) in enumerate(results):
        if action.startswith("ipset "):
            assert (flags, qd, an, ns, ar) == (0x8180, 1, 1, 0, 0), results
            ip = (socket.inet_aton("192.0.2.45") if index % 2 == 0
                  else socket.inet_pton(socket.AF_INET6, "2001:db8:1::45"))
            assert answer == ((1 if index % 2 == 0 else 28, 1, 99, len(ip)), ip), answer
        else:
            assert (flags, qd, an, ns, ar, answer) == (0x8182, 1, 0, 0, 0, None), results

# Main omits the CIDR attribute when a signed mask is outside the
# address family's range. Verify the resulting host entries in the driver.
for action in ("ipset unmasked4,inet,33 unmasked6,inet6,-1",
               "ipset ips4,inet,24 ,inet,24",
               "ipset " + "x"*32 + ",inet,24",
               "ipset " + "x"*33 + ",inet,24"):
    rules = sequence("main", "black_hole 198.51.100.47 2001:db8:2::47", action, "ttl 97")
    results = resolve(binary, [rules], [("test", 1), ("test", 28)])
    for index, (flags, qd, an, ns, ar, answer) in enumerate(results):
        if "x"*33 in action and index == 0:
            assert (flags, qd, an, ns, ar, answer) == (0x8182, 1, 0, 0, 0, None), results
        else:
            assert (flags, qd, an, ns, ar) == (0x8180, 1, 1, 0, 0), results
            assert answer[0][2] == 97, results
    print(mode, action, "ok")

with socket.socket(type=socket.SOCK_DGRAM) as upstream:
    upstream.bind(("127.0.0.1", 0))
    upstream.settimeout(2)
    # SO_RCVMARK returns the packet's sk_mark as a SOL_SOCKET / SO_MARK cmsg.
    rcvmark, mark = map(int, sys.argv[1:])
    try:
        upstream.setsockopt(socket.SOL_SOCKET, rcvmark, 1)
    except OSError as error:
        if error.errno != errno.ENOPROTOOPT:
            raise
        print("SO_RCVMARK unavailable on this kernel, skipping packet mark check")
        sys.exit(0)

    def exchange(client, addr):
        request = bytes.fromhex("00050100000100000000000001610000010001")
        client.sendto(request, addr)
        wire, ancillary, _, peer = upstream.recvmsg(2048, 128)
        marks = [struct.unpack("=I", data)[0] for level, kind, data in ancillary
                 if level == socket.SOL_SOCKET and kind == mark]
        assert marks == [5411], ancillary
        upstream.sendto(wire[:2] + bytes.fromhex("8183") + wire[4:], peer)
        assert client.recv(2048) == request[:2] + bytes.fromhex("8183") + request[4:]
        print("UDP mark", marks)

    target = dict(type="forward", tag="up", args=dict(so_mark=5411, bind_to_device="lo",
                  upstreams=[dict(addr="127.0.0.1:%d" % upstream.getsockname()[1])]))
    resolve(binary, [target, sequence("main", "$up")], [], exchange=exchange)

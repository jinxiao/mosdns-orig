//go:build linux

package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// Called only after main has verified its fresh, isolated test namespace.
// Neither endpoint of either veth is ever in the host network namespace.
func routeTest(original *os.File) {
	udp, tcp := twoPaths()
	defer udp.Close()
	defer tcp.Close()
	test := exec.Command("python3", "-E", "-B", "tests/kernel.py", os.Args[1], os.Args[2], "--routes",
		strconv.Itoa(udp.LocalAddr().(*net.UDPAddr).Port), strconv.Itoa(tcp.Addr().(*net.TCPAddr).Port))
	test.ExtraFiles = []*os.File{original}
	test.Stdout, test.Stderr = os.Stdout, os.Stderr
	received := make(chan []string, 1)
	go func() {
		var sources []string
		var packet [2048]byte
		for range 4 {
			must(udp.SetReadDeadline(time.Now().Add(10 * time.Second)))
			n, client, err := udp.ReadFromUDP(packet[:])
			must(err)
			sources = append(sources, client.IP.String())
			reply(packet[:n])
			_, err = udp.WriteToUDP(packet[:n], client)
			must(err)
		}
		for range 4 {
			must(tcp.SetDeadline(time.Now().Add(10 * time.Second)))
			conn, err := tcp.AcceptTCP()
			must(err)
			sources = append(sources, conn.RemoteAddr().(*net.TCPAddr).IP.String())
			answerTCP(conn)
		}
		received <- sources
	}()
	must(test.Run())
	sources := <-received
	expected := []string{"192.0.2.1", "192.0.2.5", "192.0.2.1", "192.0.2.5"}
	if !slices.Equal(sources[:4], expected) || !slices.Equal(sources[4:], expected) {
		panic(fmt.Sprintf("unexpected source addresses %v", sources))
	}
	fmt.Println("default, bound, override: UDP", sources[:4], "TCP", sources[4:])
}

func reply(packet []byte) {
	if len(packet) < 17 || packet[2]&128 != 0 {
		panic("invalid test query")
	}
	packet[2], packet[3] = 0x81, 0x83
}

func answerTCP(conn *net.TCPConn) {
	defer conn.Close()
	must(conn.SetDeadline(time.Now().Add(3 * time.Second)))
	var length [2]byte
	_, err := io.ReadFull(conn, length[:])
	must(err)
	data := make([]byte, 2+int(binary.BigEndian.Uint16(length[:])))
	copy(data, length[:])
	_, err = io.ReadFull(conn, data[2:])
	must(err)
	reply(data[2:])
	_, err = conn.Write(data)
	must(err)
}

func twoPaths() (*net.UDPConn, *net.TCPListener) {
	// Keep this thread pinned until it is back in the test namespace.
	runtime.LockOSThread()
	local, err := netns.Get()
	must(err)
	defer local.Close()
	peer, err := netns.New()
	must(err)
	defer peer.Close()
	remote, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	must(err)
	defer remote.Close()
	configure(remote, "lo", "198.51.100.53/32")
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("198.51.100.53")})
	must(err)
	tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP("198.51.100.53")})
	must(err)
	must(netns.Set(local))
	runtime.UnlockOSThread()
	client, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	must(err)
	defer client.Close()
	_, dst, err := net.ParseCIDR("198.51.100.53/32")
	must(err)
	for i := range 2 {
		name, other := "uplink"+strconv.Itoa(i), "dns"+strconv.Itoa(i)
		must(client.LinkAdd(&netlink.Veth{
			LinkAttrs: netlink.LinkAttrs{Name: name}, PeerName: other, PeerNamespace: netlink.NsFd(peer),
		}))
		link := configure(client, name, fmt.Sprintf("192.0.2.%d/30", 1+4*i))
		gateway := fmt.Sprintf("192.0.2.%d", 2+4*i)
		configure(remote, other, gateway+"/30")
		must(client.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: dst, Gw: net.ParseIP(gateway), Priority: 10 + i}))
	}
	return server, tcp
}

func configure(h *netlink.Handle, name, cidr string) netlink.Link {
	device, err := h.LinkByName(name)
	must(err)
	address, err := netlink.ParseAddr(cidr)
	must(err)
	must(h.AddrAdd(device, address))
	must(h.LinkSetUp(device))
	return device
}

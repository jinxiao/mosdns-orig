//go:build linux

// Start a fresh rootless network namespace, create empty sets without any
// packet-filtering chains, and check the contents after DNS traffic.
package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/google/nftables"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	routes := len(os.Args) == 4 && os.Args[3] == "--routes"
	if (!routes && len(os.Args) != 3) || os.Args[1] == os.Args[2] {
		panic("usage: netfilter <go binary> <rust binary> [--routes]")
	}
	mode := os.Getenv("MOSDNS_TEST_ISOLATED")
	if mode == "" {
		original, err := os.Open("/proc/self/ns/net")
		must(err)
		defer original.Close()
		for _, name := range []string{"go", "rust"} {
			fmt.Println("testing", name)
			child := exec.Command("/proc/self/exe", os.Args[1:]...)
			child.Env = append(os.Environ(), "MOSDNS_TEST_ISOLATED="+name)
			child.ExtraFiles = []*os.File{original}
			child.SysProcAttr = &syscall.SysProcAttr{
				Cloneflags:                 syscall.CLONE_NEWNET | syscall.CLONE_NEWUSER,
				UidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
				GidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
				GidMappingsEnableSetgroups: false,
			}
			child.Stdout, child.Stderr = os.Stdout, os.Stderr
			must(child.Run())
		}
		return
	}
	parent := os.NewFile(3, "original namespace")
	original, err := parent.Stat()
	must(err)
	defer parent.Close()
	kind, err := os.Readlink("/proc/self/fd/3")
	must(err)
	if !strings.HasPrefix(kind, "net:[") {
		panic("invalid namespace fd")
	}
	current, err := os.Stat("/proc/self/ns/net")
	must(err)
	devices, err := net.Interfaces()
	must(err)
	if original.Mode() != current.Mode() || os.SameFile(original, current) || len(devices) != 1 ||
		devices[0].Name != "lo" || devices[0].Flags&net.FlagUp != 0 {
		panic("requires fresh network namespace with loopback down")
	}
	lo, err := netlink.LinkByName("lo")
	must(err)
	must(netlink.LinkSetUp(lo))
	if routes {
		routeTest(parent)
		return
	}
	for name, family := range map[string]uint8{"ips4": syscall.AF_INET, "ips6": syscall.AF_INET6, "unmasked4": syscall.AF_INET, "unmasked6": syscall.AF_INET6} {
		must(netlink.IpsetCreate(name, "hash:net", netlink.IpsetCreateOptions{Family: family}))
	}
	c := &nftables.Conn{}
	table := c.AddTable(&nftables.Table{Name: "dns", Family: nftables.TableFamilyINet})
	for _, name := range []string{"host4", "host6", "prefix4", "prefix6"} {
		kind := nftables.TypeIPAddr
		if name[len(name)-1] == '6' {
			kind = nftables.TypeIP6Addr
		}
		must(c.AddSet(&nftables.Set{Table: table, Name: name, KeyType: kind, Interval: name[0] == 'p'}, nil))
	}
	must(c.Flush())
	test := exec.Command("python3", "-E", "-B", "tests/kernel.py", os.Args[1], os.Args[2], strconv.Itoa(unix.SO_RCVMARK), strconv.Itoa(unix.SO_MARK))
	test.ExtraFiles = []*os.File{parent}
	test.Stdout, test.Stderr = os.Stdout, os.Stderr
	must(test.Run())
	for name, want := range map[string]string{"ips4": "192.0.2.0/24", "ips6": "2001:db8:1::/64", "unmasked4": "198.51.100.47/32", "unmasked6": "2001:db8:2::47/128"} {
		contents, err := netlink.IpsetList(name)
		must(err)
		var got []string
		for _, elem := range contents.Entries {
			got = append(got, fmt.Sprintf("%s/%d", elem.IP, elem.CIDR))
		}
		if !slices.Equal(got, []string{want}) {
			panic(fmt.Sprintf("%s: got %v, want %v", name, got, want))
		}
		fmt.Println(name, got)
	}
	for name, want := range map[string][]string{
		"host4": {"192.0.2.44"}, "host6": {"2001:db8:1::44"},
		"prefix4": {"192.0.2.0", "end:192.0.3.0"}, "prefix6": {"2001:db8:1::", "end:2001:db8:1:1::"},
	} {
		set, err := c.GetSetByName(table, name)
		must(err)
		contents, err := c.GetSetElements(set)
		must(err)
		var got []string
		for _, elem := range contents {
			ip := net.IP(elem.Key).String()
			if elem.IntervalEnd {
				ip = "end:" + ip
			}
			got = append(got, ip)
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			panic(fmt.Sprintf("%s: got %v, want %v", name, got, want))
		}
		fmt.Println(name, got)
	}
}

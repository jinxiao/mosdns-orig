package dnswire

import (
	"bytes"
	"net"
	"reflect"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func dirtyBuffer(n int) *[]byte {
	b := bytes.Repeat([]byte{0xaa}, n)
	return &b
}

func fixture(name string, typ uint16, reply, edns bool) *dns.Msg {
	m := new(dns.Msg).SetQuestion(name, typ)
	m.Id = 0xABCD
	m.Compress = true
	if reply {
		m.Response = true
		hdr := dns.RR_Header{Name: name, Rrtype: typ, Class: dns.ClassINET, Ttl: 86400}
		if typ == dns.TypeA {
			m.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.IPv4(192, 0, 2, 1)}}
		} else {
			m.Answer = []dns.RR{&dns.AAAA{Hdr: hdr, AAAA: net.ParseIP("2001:db8::1")}}
		}
	}
	if edns {
		m.SetEdns0(1232, true)
		m.Rcode = 0x123
	}
	return m
}

func TestCodec(t *testing.T) {
	maxName := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("b", 61) + "."
	for _, name := range []string{"a.", "_DNS-123.eXample.net.", strings.Repeat("a", 63) + ".", strings.Repeat("b", 62) + ".c.", maxName} {
		for _, typ := range []uint16{dns.TypeA, dns.TypeAAAA} {
			for flags := 0; flags < 8; flags++ {
				m := fixture(name, typ, flags&1 != 0, flags&2 != 0)
				m.Compress = flags&4 != 0
				m.Zero, m.Authoritative, m.Truncated = true, true, true
				m.RecursionAvailable, m.AuthenticatedData, m.CheckingDisabled = true, true, true
				m.Opcode = 15
				want, err := m.Copy().Pack()
				if err != nil {
					t.Fatal(err)
				}
				got := Pack(m, 2, dirtyBuffer)
				if got == nil || !bytes.Equal((*got)[2:], want) || !bytes.Equal((*got)[:2], []byte{0xaa, 0xaa}) {
					t.Fatalf("encode mismatch for %s, type %d, flags %d", name, typ, flags)
				}
				if (m.Compress || !m.Response) && decode(want) == nil {
					t.Fatal("missed fast path", name, typ, flags)
				}
				checkDecode(t, want)
			}
		}
	}
}

func checkDecode(t *testing.T, wire []byte) {
	t.Helper()
	original := bytes.Clone(wire)
	want := new(dns.Msg)
	wantErr := want.Unpack(wire)
	got, err := Unpack(original)
	clear(original) // emulate immediate reuse of a UDP read buffer
	if (err != nil) != (wantErr != nil) || (err == nil && !reflect.DeepEqual(got, want)) {
		t.Fatalf("wire %x: got %#v (%v), want %#v (%v)", wire, got, err, want, wantErr)
	}
}

func TestFallback(t *testing.T) {
	m := fixture("example.org.", dns.TypeA, true, true)
	m.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_NSID{Code: dns.EDNS0NSID, Nsid: "abcd"}}
	multi := fixture("example.org.", dns.TypeAAAA, true, false)
	multi.Answer = append(multi.Answer, dns.Copy(multi.Answer[0]))
	other := fixture("example.org.", dns.TypeA, true, false)
	other.Answer[0].Header().Name = "other.org."
	for _, msg := range []*dns.Msg{m, multi, other, fixture(".", dns.TypeA, false, false), fixture(`a\.b.net.`, dns.TypeA, false, false)} {
		wire, err := msg.Pack()
		if err != nil {
			t.Fatal(err)
		}
		if Pack(msg, 0, dirtyBuffer) != nil || decode(wire) != nil {
			t.Fatalf("expected fallback: %x", wire)
		}
		checkDecode(t, wire)
	}
}

func TestDotMask(t *testing.T) {
	for i := range 64 {
		b := bytes.Repeat([]byte("a"), 64)
		b[i] = '.'
		if dotMask(string(b)) != uint64(1)<<i {
			t.Fatal(i)
		}
		b[i] = '\\'
		b[(i+1)%64] = '.'
		if dotMask(string(b)) != 0 {
			t.Fatal(i)
		}
	}
}

func FuzzDNSWire(f *testing.F) {
	for _, m := range []*dns.Msg{fixture("a.", dns.TypeA, false, false), fixture("_www.Test.", dns.TypeA, true, true), fixture("x.y.", dns.TypeAAAA, true, false)} {
		b, err := m.Pack()
		if err != nil {
			f.Fatal(err)
		}
		for i := 0; i <= len(b); i++ {
			f.Add(b[:i])
		}
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 4096 {
			t.Skip()
		}
		if len(b) <= 64 {
			name := string(b)
			var want uint64
			for i, c := range b {
				if c == '\\' {
					want = 0
					break
				}
				if c == '.' {
					want |= 1 << i
				}
			}
			if dotMask(name) != want {
				t.Fatalf("bad dot mask for %x", b)
			}
		}
		checkDecode(t, b)
		if len(b) < 254 {
			m := fixture(string(b)+".", dns.TypeA, true, true)
			if buf := Pack(m, 0, dirtyBuffer); buf != nil {
				want, err := m.Pack()
				if err != nil || !bytes.Equal(*buf, want) {
					t.Fatalf("encode %x: %x != %x (%v)", b, *buf, want, err)
				}
			}
		}
	})
}

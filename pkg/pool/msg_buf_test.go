package pool

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"

	"github.com/miekg/dns"
)

func TestWireFraming(t *testing.T) {
	for _, name := range []string{"www.Example.net.", `a\.b.example.net.`, ".", "not-absolute", "bad..label."} {
		m := new(dns.Msg).SetQuestion(name, dns.TypeAAAA).SetEdns0(1232, true)
		m.Response = true
		m.Compress = true
		m.Answer = []dns.RR{&dns.AAAA{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("2001:db8::1")}}
		want, wantErr := m.Copy().Pack()
		for _, tcp := range []bool{false, true} {
			pack := PackBuffer
			if tcp {
				pack = PackTCPBuffer
			}
			buf, err := pack(m)
			if (wantErr != nil) != (err != nil) {
				t.Fatalf("%s tcp=%v: got %v want %v", name, tcp, err, wantErr)
			}
			if err != nil {
				continue
			}
			wire := *buf
			if tcp {
				if int(binary.BigEndian.Uint16(wire)) != len(want) {
					t.Fatal("incorrect TCP length")
				}
				wire = wire[2:]
			}
			if !bytes.Equal(wire, want) {
				t.Fatalf("%s tcp=%v: %x != %x", name, tcp, wire, want)
			}
			ReleaseBuf(buf)
		}
	}
}

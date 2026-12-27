// Package dnswire specializes common single-question DNS messages. Anything
// outside the supported shapes goes through miekg/dns unchanged.
package dnswire

import (
	"encoding/binary"

	"github.com/miekg/dns"
)

const (
	headerSize      = 12
	optSize         = 11 // root owner and fixed RR fields, no options
	questionPointer = 0xc00c
)

var be = binary.BigEndian

// Unpack returns a message independent of the caller's reusable wire buffer.
func Unpack(wire []byte) (*dns.Msg, error) {
	if m := decode(wire); m != nil {
		return m, nil
	}
	m := new(dns.Msg)
	if err := m.Unpack(wire); err != nil {
		return nil, err
	}
	return m, nil
}

type packet struct {
	dns.Msg
	question [1]dns.Question
}

func decode(wire []byte) *dns.Msg {
	if len(wire) < headerSize+5 || be.Uint16(wire[4:]) != 1 || be.Uint16(wire[6:]) > 1 ||
		be.Uint16(wire[8:]) != 0 || be.Uint16(wire[10:]) > 1 {
		return nil
	}
	body := wire[headerSize:]
	var opt []byte
	if wire[11] == 1 {
		if len(body) < 5+optSize {
			return nil
		}
		opt = body[len(body)-optSize:]
		if opt[0] != 0 || be.Uint16(opt[1:]) != dns.TypeOPT || be.Uint16(opt[9:]) != 0 {
			return nil
		}
		body = body[:len(body)-optSize]
	}
	// Leave room for QTYPE and QCLASS. RFC 1035 limits the complete
	// uncompressed name (including its zero terminator) to 255 octets.
	end := scanName(body[:min(255, len(body)-4)])
	if end == 0 {
		return nil
	}
	fields := body[end+1 : end+5]
	answer := body[end+5:]
	if wire[7] == 0 {
		if len(answer) != 0 {
			return nil
		}
	} else if !addressAnswer(answer) {
		return nil
	}

	// All label sizes have been checked. Shift past the first length
	// byte, replacing each following length byte (including root) by '.'.
	var name [254]byte
	copy(name[:end], body[1:end+1])
	for i := 0; i < end; {
		i += int(body[i]) + 1
		name[i-1] = '.'
	}
	var p *packet
	if opt == nil {
		p = new(packet)
	} else {
		x := new(struct {
			packet
			extra [1]dns.RR
			opt   dns.OPT
		})
		p = &x.packet
		x.opt.Hdr = dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT, Class: be.Uint16(opt[3:]), Ttl: be.Uint32(opt[5:])}
		x.extra[0] = &x.opt
		p.Extra = x.extra[:]
		p.Rcode = x.opt.ExtendedRcode()
	}
	p.Id = be.Uint16(wire)
	p.Response = wire[2]&128 != 0
	p.Opcode = int(wire[2] >> 3 & 15)
	p.Authoritative = wire[2]&4 != 0
	p.Truncated = wire[2]&2 != 0
	p.RecursionDesired = wire[2]&1 != 0
	p.RecursionAvailable = wire[3]&128 != 0
	p.Zero = wire[3]&64 != 0
	p.AuthenticatedData = wire[3]&32 != 0
	p.CheckingDisabled = wire[3]&16 != 0
	p.Rcode |= int(wire[3] & 15)
	p.question[0] = dns.Question{Name: string(name[:end]), Qtype: be.Uint16(fields), Qclass: be.Uint16(fields[2:])}
	p.Question = p.question[:]
	if len(answer) > 0 {
		p.Answer = decodeAddress(answer, p.question[0].Name)
	}
	return &p.Msg
}

// Only accept an owner pointing to the exact question. Other names,
// pointer chains and unusual lengths need the full resource record parser.
func addressAnswer(b []byte) bool {
	return (len(b) == 16 || len(b) == 28) && be.Uint16(b) == questionPointer &&
		int(be.Uint16(b[10:])) == len(b)-12 &&
		(len(b) == 16 && be.Uint16(b[2:]) == dns.TypeA || len(b) == 28 && be.Uint16(b[2:]) == dns.TypeAAAA)
}

func decodeAddress(b []byte, name string) []dns.RR {
	hdr := dns.RR_Header{Name: name, Rrtype: be.Uint16(b[2:]), Class: be.Uint16(b[4:]), Ttl: be.Uint32(b[6:]), Rdlength: be.Uint16(b[10:])}
	if hdr.Rrtype == dns.TypeA {
		x := new(struct {
			records [1]dns.RR
			a       dns.A
			ip      [4]byte
		})
		copy(x.ip[:], b[12:])
		x.a = dns.A{Hdr: hdr, A: x.ip[:]}
		x.records[0] = &x.a
		return x.records[:]
	}
	x := new(struct {
		records [1]dns.RR
		a       dns.AAAA
		ip      [16]byte
	})
	copy(x.ip[:], b[12:])
	x.a = dns.AAAA{Hdr: hdr, AAAA: x.ip[:]}
	x.records[0] = &x.a
	return x.records[:]
}

package dnswire

import (
	"math/bits"
	"strings"

	"github.com/miekg/dns"
)

// Pack allocates the final buffer only once, with prefix bytes reserved
// for framing. A nil result requests normal dns.Msg.PackBuffer handling.
// With just one repeated owner we know the compression pointer up front
// and don't need a per-message suffix map.
func Pack(m *dns.Msg, prefix int, get func(int) *[]byte) *[]byte {
	if len(m.Question) != 1 || len(m.Answer) > 1 || len(m.Ns) != 0 || len(m.Extra) > 1 ||
		uint(m.Opcode) > 15 || uint(m.Rcode) > 4095 {
		return nil
	}
	q := m.Question[0]
	if len(q.Name) < 2 || len(q.Name) > 254 {
		return nil
	}
	// Up to 64 bytes, a single word describes every label boundary.
	// Requiring the last dot and rejecting empty labels also bounds each
	// label to at most 63 octets. Escapes always use the full DNS parser.
	var dots uint64
	if len(q.Name) <= 64 {
		dots = dotMask(q.Name)
		if dots>>(len(q.Name)-1) == 0 || dots&1 != 0 || dots&(dots<<1) != 0 {
			return nil
		}
	} else if strings.IndexByte(q.Name, '\\') >= 0 {
		return nil
	}
	var opt *dns.OPT
	if len(m.Extra) == 1 {
		opt, _ = m.Extra[0].(*dns.OPT)
		if opt == nil || opt.Hdr.Name != "." || opt.Hdr.Rrtype != dns.TypeOPT || len(opt.Option) != 0 {
			return nil
		}
	} else if m.Rcode > 15 {
		return nil
	}

	n := len(q.Name) + 1
	size := headerSize + n + 4 + len(m.Extra)*optSize
	var hdr *dns.RR_Header
	var ip []byte
	if len(m.Answer) == 1 {
		switch a := m.Answer[0].(type) {
		case *dns.A:
			if a.Hdr.Rrtype != dns.TypeA {
				return nil
			}
			hdr, ip = &a.Hdr, a.A.To4()
		case *dns.AAAA:
			if a.Hdr.Rrtype != dns.TypeAAAA || len(a.AAAA) != 16 {
				return nil
			}
			hdr, ip = &a.Hdr, a.AAAA
		default:
			return nil
		}
		if hdr.Name != q.Name || ip == nil {
			return nil
		}
		size += 10 + len(ip)
		if m.Compress {
			size += 2
		} else {
			size += n
		}
	}

	var longName [255]byte
	if dots == 0 {
		if _, err := dns.PackDomainName(q.Name, longName[:], 0, nil, false); err != nil {
			return nil
		}
	}
	buf := get(prefix + size)
	b := (*buf)[prefix:]
	be.PutUint16(b, m.Id)
	be.PutUint16(b[2:], flags(m))
	be.PutUint16(b[4:], 1)
	be.PutUint16(b[6:], uint16(len(m.Answer)))
	be.PutUint16(b[8:], 0)
	be.PutUint16(b[10:], uint16(len(m.Extra)))
	b = b[headerSize:]
	owner := b[:n]
	if dots == 0 {
		copy(owner, longName[:n])
	} else {
		copy(owner[1:], q.Name)
		start := 0
		for dots != 0 {
			end := bits.TrailingZeros64(dots)
			owner[start] = byte(end - start)
			start = end + 1
			dots &= dots - 1
		}
		owner[n-1] = 0
	}
	be.PutUint16(b[n:], q.Qtype)
	be.PutUint16(b[n+2:], q.Qclass)
	b = b[n+4:]
	if hdr != nil {
		if m.Compress {
			be.PutUint16(b, questionPointer)
			b = b[2:]
		} else {
			copy(b, owner)
			b = b[n:]
		}
		be.PutUint16(b, hdr.Rrtype)
		be.PutUint16(b[2:], hdr.Class)
		be.PutUint32(b[4:], hdr.Ttl)
		be.PutUint16(b[8:], uint16(len(ip)))
		copy(b[10:], ip)
		b = b[10+len(ip):]
	}
	if opt != nil {
		// Match the side effect of miekg/dns, even for a zero extended code.
		opt.SetExtendedRcode(uint16(m.Rcode))
		b[0] = 0
		be.PutUint16(b[1:], dns.TypeOPT)
		be.PutUint16(b[3:], opt.Hdr.Class)
		be.PutUint32(b[5:], opt.Hdr.Ttl)
		be.PutUint16(b[9:], 0)
	}
	return buf
}

func flags(m *dns.Msg) uint16 {
	f := uint16(m.Opcode)<<11 | uint16(m.Rcode&15)
	if m.Response {
		f |= 1 << 15
	}
	if m.Authoritative {
		f |= 1 << 10
	}
	if m.Truncated {
		f |= 1 << 9
	}
	if m.RecursionDesired {
		f |= 1 << 8
	}
	if m.RecursionAvailable {
		f |= 1 << 7
	}
	if m.Zero {
		f |= 1 << 6
	}
	if m.AuthenticatedData {
		f |= 1 << 5
	}
	if m.CheckingDisabled {
		f |= 1 << 4
	}
	return f
}

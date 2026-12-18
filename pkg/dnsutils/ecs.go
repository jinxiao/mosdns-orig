package dnsutils

import (
	"net"

	"github.com/miekg/dns"
)

// ECSOption returns the single ECS option, if present. A false result
// indicates duplicate or malformed options that cannot be cached safely.
func ECSOption(opt *dns.OPT) (*dns.EDNS0_SUBNET, bool) {
	var ecs *dns.EDNS0_SUBNET
	if opt != nil {
		for _, option := range opt.Option {
			if option.Option() == dns.EDNS0SUBNET {
				e, ok := option.(*dns.EDNS0_SUBNET)
				if !ok || e == nil || ecs != nil {
					return nil, false
				}
				ecs = e
			}
		}
	}
	return ecs, true
}

// SubnetKey uses the exact source network sent on the wire, never a
// broader scope from the answer. Generated ECS can still contain host bits.
func SubnetKey(ecs *dns.EDNS0_SUBNET, buf *[18]byte) []byte {
	ip := ecs.Address
	switch ecs.Family {
	case 1:
		ip = ip.To4()
		if ip == nil {
			return nil
		}
	case 2:
		if len(ip) != net.IPv6len {
			return nil
		}
	default:
		return nil
	}
	bits := int(ecs.SourceNetmask)
	if bits > len(ip)*8 {
		return nil
	}
	buf[0], buf[1] = byte(ecs.Family), ecs.SourceNetmask
	key := append(buf[:2], ip[:(bits+7)/8]...)
	if rem := bits % 8; rem != 0 {
		key[len(key)-1] &= 0xff << (8 - rem)
	}
	return key
}

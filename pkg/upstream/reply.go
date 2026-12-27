package upstream

import (
	"context"
	"encoding/binary"

	"github.com/IrineSistiana/mosdns/v5/internal/dnswire"
	"github.com/IrineSistiana/mosdns/v5/pkg/dnsutils"
	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
	"github.com/miekg/dns"
)

// ExchangeMsg exchanges a packed single-question query and returns the
// validated reply. Pass the original question by value so a concurrent
// forwarder can stop waiting without leaving a shared query behind.
func ExchangeMsg(ctx context.Context, u Upstream, wire []byte, question dns.Question) (*dns.Msg, error) {
	var r *dns.Msg
	var buf *[]byte
	var err error
	if m, ok := u.(*multiUpstream); ok {
		buf, r, err = m.exchange(ctx, wire, question)
	} else {
		buf, r, err = exchangeChecked(ctx, u, wire, question)
	}
	if err != nil {
		return nil, err
	}
	pool.ReleaseBuf(buf)
	return r, nil
}

// Return the original bytes as well as the decoded message to avoid unpacking
// the winning response twice on the multi-address forwarding path.
func exchangeChecked(ctx context.Context, u Upstream, q []byte, question dns.Question) (*[]byte, *dns.Msg, error) {
	buf, err := u.ExchangeContext(ctx, q)
	if err != nil {
		return nil, nil, err
	}
	if buf == nil {
		return nil, nil, dns.ErrShortRead
	}
	b := *buf
	r, err := dnswire.Unpack(b)
	if err == nil {
		// dns.Msg.Unpack tolerates missing sections in short replies.
		if len(q) < dnsutils.DnsHeaderLen || !dnsutils.MatchesReply(r, binary.BigEndian.Uint16(q), int(q[2]>>3&15), question) ||
			int(binary.BigEndian.Uint16(b[4:])) != len(r.Question) ||
			int(binary.BigEndian.Uint16(b[6:])) != len(r.Answer) ||
			int(binary.BigEndian.Uint16(b[8:])) != len(r.Ns) ||
			int(binary.BigEndian.Uint16(b[10:])) != len(r.Extra) {
			err = dns.ErrRdata
		}
	}
	if err != nil {
		pool.ReleaseBuf(buf)
		return nil, nil, err
	}
	return buf, r, nil
}

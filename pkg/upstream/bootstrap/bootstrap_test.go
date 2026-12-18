package bootstrap

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestBootstrapResponse(t *testing.T) {
	const (
		a     = "resolver.test. 60 IN A 192.0.2.1"
		aaaa  = "resolver.test. 60 IN AAAA 2001:db8::1"
		other = "other.test. 60 IN A 192.0.2.2"
		cname = "resolver.test. 60 IN CNAME alias.test."
	)
	for _, tc := range []struct {
		name    string
		version int
		change  func(*dns.Msg)
		answers []string
		want    string
	}{
		{name: "query", change: func(m *dns.Msg) { m.Response = false }},
		{name: "id", change: func(m *dns.Msg) { m.Id++ }},
		{name: "opcode", change: func(m *dns.Msg) { m.Opcode = dns.OpcodeStatus }},
		{name: "truncated", change: func(m *dns.Msg) { m.Truncated = true }},
		{name: "rcode", change: func(m *dns.Msg) { m.Rcode = dns.RcodeServerFailure }},
		{name: "missing question", change: func(m *dns.Msg) { m.Question = nil }},
		{name: "extra question", change: func(m *dns.Msg) { m.Question = append(m.Question, m.Question[0]) }},
		{name: "name", change: func(m *dns.Msg) { m.Question[0].Name = "other.test." }},
		{name: "type", change: func(m *dns.Msg) { m.Question[0].Qtype = dns.TypeAAAA }},
		{name: "class", change: func(m *dns.Msg) { m.Question[0].Qclass = dns.ClassCHAOS }},
		{name: "unrelated", answers: []string{other}},
		{name: "wrong class", answers: []string{"resolver.test. 60 CH A 192.0.2.1"}},
		{name: "wrong family v4", version: 4, answers: []string{aaaa}},
		{name: "wrong family v6", version: 6, answers: []string{a}},
		{name: "mapped v4", version: 6, answers: []string{"resolver.test. 60 IN AAAA ::ffff:192.0.2.1"}},
		{name: "unrelated alias", answers: []string{cname, "another.test. 60 IN CNAME other.test.", other}},
		{name: "alias loop", answers: []string{cname, "alias.test. 60 IN CNAME resolver.test.", other}},
		{name: "conflicting aliases", answers: []string{cname, "resolver.test. 60 IN CNAME other.test.", other}},
		{name: "alias and address", answers: []string{a, cname}},
		{name: "direct", want: "192.0.2.1"},
		{name: "v6", version: 6, answers: []string{a, aaaa}, want: "2001:db8::1"},
		{name: "unordered aliases", change: func(m *dns.Msg) { m.Question[0].Name = "RESOLVER.test." },
			answers: []string{other, "END.test. 3600 IN A 192.0.2.3", "Alias.test. 600 IN CNAME end.test.", cname}, want: "192.0.2.3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.answers == nil {
				tc.answers = []string{a}
			}
			var answers []dns.RR
			for _, line := range tc.answers {
				rr, err := dns.NewRR(line)
				require.NoError(t, err)
				answers = append(answers, rr)
			}
			conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			require.NoError(t, err)
			defer conn.Close()
			server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
				resp := new(dns.Msg).SetReply(q)
				resp.Answer = answers
				if tc.change != nil {
					tc.change(resp)
				}
				if err := w.WriteMsg(resp); err != nil {
					t.Error(err)
				}
			})}
			go server.ActivateAndServe()
			defer server.Shutdown()

			b, err := New("resolver.test", 853, conn.LocalAddr().(*net.UDPAddr).AddrPort(), tc.version, zap.NewNop())
			require.NoError(t, err)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			addr, ttl, err := b.updateAddr(ctx)
			require.NoError(t, ctx.Err())
			if tc.want == "" {
				if err == nil || b.ready || b.addrStr != "" {
					t.Fatalf("invalid response installed bootstrap address %q, error %v", b.addrStr, err)
				}
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, addr.String())
			require.EqualValues(t, 60, ttl)
		})
	}
}

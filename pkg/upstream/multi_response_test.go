package upstream

import (
	"context"
	"testing"

	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestMultiResponseFallback(t *testing.T) {
	q := new(dns.Msg).SetQuestion("example.test.", dns.TypeA)
	wire, err := q.Pack()
	require.NoError(t, err)
	for _, tc := range []struct {
		name     string
		edit     func(*dns.Msg)
		corrupt  func([]byte) []byte
		attempts int
	}{
		{"malformed", func(r *dns.Msg) {}, func(b []byte) []byte { return b[:14] }, 2},
		{"missing answer", func(r *dns.Msg) {}, func(b []byte) []byte { b[7] = 1; return b }, 2},
		{"wrong question", func(r *dns.Msg) { r.Question[0].Name = "other.test." }, nil, 2},
		{"missing QR", func(r *dns.Msg) { r.Response = false }, nil, 2},
		{"wrong ID", func(r *dns.Msg) { r.Id++ }, nil, 2},
		{"SERVFAIL", func(r *dns.Msg) { r.Rcode = dns.RcodeServerFailure }, nil, 1},
		{"NXDOMAIN", func(r *dns.Msg) { r.Rcode = dns.RcodeNameError }, nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			target := &testTarget{exchange: func(context.Context) (*[]byte, error) {
				calls++
				r := new(dns.Msg).SetReply(q)
				if calls == 1 {
					tc.edit(r)
				}
				b, err := pool.PackBuffer(r)
				if calls == 1 && tc.corrupt != nil {
					*b = tc.corrupt(*b)
				}
				return b, err
			}}
			m := &multiUpstream{targets: []Upstream{target, target}}
			resp, err := m.ExchangeContext(t.Context(), wire)
			require.NoError(t, err)
			defer pool.ReleaseBuf(resp)
			require.Equal(t, tc.attempts, calls)
		})
	}
}

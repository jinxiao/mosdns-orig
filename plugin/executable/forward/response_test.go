package fastforward

import (
	"context"
	"testing"

	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

type wireReply []byte

func (wireReply) Close() error { return nil }
func (r wireReply) ExchangeContext(context.Context, []byte) (*[]byte, error) {
	b := pool.GetBuf(len(r))
	copy(*b, r)
	return b, nil
}

func fixedForward(t testing.TB, r *dns.Msg) *Forward {
	t.Helper()
	wire, err := r.Pack()
	require.NoError(t, err)
	u := newWrapper(0, UpstreamConfig{}, "test")
	u.u = wireReply(wire)
	return &Forward{args: &Args{}, logger: zap.NewNop(), us: []*upstreamWrapper{u}}
}

func TestForwardChecksReply(t *testing.T) {
	for _, tc := range []struct {
		name  string
		edit  func(*dns.Msg)
		valid bool
	}{
		{"id", func(r *dns.Msg) { r.Id++ }, false},
		{"query", func(r *dns.Msg) { r.Response = false }, false},
		{"opcode", func(r *dns.Msg) { r.Opcode = dns.OpcodeStatus }, false},
		{"missing", func(r *dns.Msg) { r.Question = nil }, false},
		{"extra", func(r *dns.Msg) { r.Question = append(r.Question, r.Question[0]) }, false},
		{"name", func(r *dns.Msg) { r.Question[0].Name = "other.test." }, false},
		{"type", func(r *dns.Msg) { r.Question[0].Qtype = dns.TypeAAAA }, false},
		{"class", func(r *dns.Msg) { r.Question[0].Qclass = dns.ClassCHAOS }, false},
		{"case", func(r *dns.Msg) { r.Question[0].Name = "EXAMPLE.test." }, true},
		{"negative", func(r *dns.Msg) { r.Rcode = dns.RcodeNameError }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := query_context.NewContext(new(dns.Msg).SetQuestion("example.test.", dns.TypeA))
			r := new(dns.Msg).SetReply(q.Q())
			tc.edit(r)
			err := fixedForward(t, r).Exec(t.Context(), q)
			if tc.valid {
				require.NoError(t, err)
				require.NotNil(t, q.R())
			} else {
				require.Error(t, err)
				require.Nil(t, q.R())
			}
		})
	}
}

func BenchmarkForwardReply(b *testing.B) {
	q := query_context.NewContext(new(dns.Msg).SetQuestion("example.test.", dns.TypeA))
	f := fixedForward(b, new(dns.Msg).SetReply(q.Q()))
	ctx := b.Context()
	b.ReportAllocs()
	for b.Loop() {
		if err := f.Exec(ctx, q); err != nil {
			b.Fatal(err)
		}
	}
}

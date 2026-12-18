package query_context

import (
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestNewContextDNSSEC(t *testing.T) {
	for _, do := range []bool{false, true} {
		q := new(dns.Msg).SetQuestion("example.test.", dns.TypeA).SetEdns0(4096, do)
		q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_NSID{Code: dns.EDNS0NSID}}
		ctx := NewContext(q)
		require.Equal(t, do, ctx.QOpt().Do(), "upstream DO")
		require.Equal(t, do, ctx.RespOpt().Do(), "response DO")
		require.Empty(t, ctx.QOpt().Option)
		require.Len(t, ctx.ClientOpt().Option, 1)
		require.Equal(t, uint16(edns0Size), ctx.QOpt().UDPSize())
		require.Equal(t, do, ctx.Copy().QOpt().Do())
	}
	ctx := NewContext(new(dns.Msg).SetQuestion("example.test.", dns.TypeA))
	require.False(t, ctx.QOpt().Do())
	require.Nil(t, ctx.RespOpt())
}

func BenchmarkNewContextDNSSEC(b *testing.B) {
	q := new(dns.Msg).SetQuestion("example.test.", dns.TypeA).SetEdns0(1232, true)
	opt := q.IsEdns0()
	b.ReportAllocs()
	for b.Loop() {
		q.Extra[0] = opt
		NewContext(q)
	}
}

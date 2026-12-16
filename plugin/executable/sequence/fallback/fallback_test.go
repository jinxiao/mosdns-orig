package fallback

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/ecs_handler"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestFallbackECS(t *testing.T) {
	handler, err := ecs_handler.NewHandler(ecs_handler.Args{Forward: true})
	require.NoError(t, err)
	withECS := func(next sequence.Executable) sequence.ExecutableFunc {
		return func(ctx context.Context, q *query_context.Context) error {
			return handler.Exec(ctx, q, sequence.NewChainWalker([]*sequence.ChainNode{{E: next}}, nil))
		}
	}
	subnet := func(scope uint8) *dns.EDNS0_SUBNET {
		return &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, SourceScope: scope, Address: net.IPv4(192, 0, 2, 0)}
	}
	upstream := sequence.ExecutableFunc(func(_ context.Context, q *query_context.Context) error {
		r := new(dns.Msg).SetReply(q.Q())
		r.SetEdns0(4096, false)
		r.IsEdns0().Option = []dns.EDNS0{subnet(16), &dns.EDNS0_NSID{Code: dns.EDNS0NSID}}
		q.SetResponse(r)
		q.SetMark(7)
		return nil
	})
	fail := sequence.ExecutableFunc(func(_ context.Context, q *query_context.Context) error {
		if opt := q.RespOpt(); opt != nil {
			opt.Option = append(opt.Option, subnet(8))
		}
		return nil // no response
	})
	for _, tc := range []struct {
		name                                   string
		secondary, outerHandler, noEDNS, noECS bool
	}{
		{name: "primary"},
		{name: "secondary after primary fails", secondary: true},
		{name: "handler outside fallback", outerHandler: true},
		{name: "client without ECS", noECS: true},
		{name: "client without EDNS", noEDNS: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg := new(dns.Msg).SetQuestion("example.org.", dns.TypeA)
			if !tc.noEDNS {
				msg.SetEdns0(1232, true)
				if !tc.noECS {
					msg.IsEdns0().Option = []dns.EDNS0{subnet(0)}
				}
			}
			q := query_context.NewContext(msg)
			f := &fallback{primary: withECS(upstream), secondary: fail, fastFallbackDuration: time.Second, logger: zap.NewNop()}
			var entry sequence.Executable = f
			if tc.outerHandler {
				f.primary = upstream
				entry = withECS(f)
			}
			if tc.secondary {
				f.primary, f.secondary = f.secondary, f.primary
			}

			require.NoError(t, entry.Exec(t.Context(), q))
			require.NotNil(t, q.R())
			require.Nil(t, q.R().IsEdns0())
			require.False(t, q.HasMark(7))
			require.NotNil(t, q.UpstreamOpt())
			require.Len(t, q.UpstreamOpt().Option, 2)
			if tc.noEDNS {
				require.Nil(t, q.RespOpt())
				return
			}
			require.True(t, q.RespOpt().Do())
			if tc.noECS {
				require.Empty(t, q.RespOpt().Option)
				return
			}
			require.Equal(t, []dns.EDNS0{subnet(16)}, q.RespOpt().Option)
			require.Equal(t, []dns.EDNS0{subnet(0)}, q.ClientOpt().Option)
		})
	}
}

func TestFallbackLatePrimary(t *testing.T) {
	msg := new(dns.Msg).SetQuestion("example.org.", dns.TypeA)
	msg.SetEdns0(1232, true)
	q := query_context.NewContext(msg)
	release := make(chan struct{})
	done := make(chan struct{})
	f := fallback{
		fastFallbackDuration: time.Millisecond,
		primary: sequence.ExecutableFunc(func(_ context.Context, branch *query_context.Context) error {
			defer close(done)
			<-release
			branch.SetResponse(new(dns.Msg).SetRcode(branch.Q(), dns.RcodeNameError))
			branch.RespOpt().Option = append(branch.RespOpt().Option, &dns.EDNS0_NSID{})
			return nil
		}),
		secondary: sequence.ExecutableFunc(func(_ context.Context, branch *query_context.Context) error {
			branch.SetResponse(new(dns.Msg).SetReply(branch.Q()))
			return nil
		}),
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	err := f.Exec(ctx, q)
	close(release)
	<-done
	require.NoError(t, err)
	require.Equal(t, dns.RcodeSuccess, q.R().Rcode)
	require.Empty(t, q.RespOpt().Option)
	require.Nil(t, q.UpstreamOpt())
}

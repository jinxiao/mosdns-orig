package cache

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/ecs_handler"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence"
	"github.com/klauspost/compress/gzip"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func testQuery() *dns.Msg {
	return new(dns.Msg).SetQuestion("example.test.", dns.TypeA)
}

func testReply(q *dns.Msg, last byte) *dns.Msg {
	r := new(dns.Msg).SetReply(q)
	r.Answer = []dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: q.Question[0].Name, Class: q.Question[0].Qclass, Rrtype: dns.TypeA, Ttl: 60},
		A:   net.IPv4(192, 0, 2, last),
	}}
	return r
}

func TestCacheIsolation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*dns.Msg)
	}{
		{"QCLASS", func(q *dns.Msg) { q.Question[0].Qclass = dns.ClassCHAOS }},
		{"RD", func(q *dns.Msg) { q.RecursionDesired = false }},
		{"DO", func(q *dns.Msg) { q.SetEdns0(1232, true) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := NewCache(&Args{}, Opts{})
			defer c.Close()
			q := testQuery()
			c.saveResponse(getMsgKey(q), testReply(q, 1))
			changed := testQuery()
			tc.change(changed)
			ctx := query_context.NewContext(changed)
			require.NoError(t, c.Exec(t.Context(), ctx, sequence.ChainWalker{}))
			require.Nil(t, ctx.R(), "different %s reused the original answer", tc.name)
			ctx = query_context.NewContext(testQuery())
			require.NoError(t, c.Exec(t.Context(), ctx, sequence.ChainWalker{}))
			require.NotNil(t, ctx.R())
		})
	}
}

func testSubnet(ip string) *dns.EDNS0_SUBNET {
	return &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP(ip)}
}

func TestCacheECSIsolation(t *testing.T) {
	for _, tc := range []struct {
		name               string
		client, cacheFirst bool
	}{
		{"forwarded", true, false},
		{"generated", false, false},
		{"forwarded_after_lookup", true, true},
		{"generated_after_lookup", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := NewCache(&Args{}, Opts{})
			defer c.Close()
			handler, err := ecs_handler.NewHandler(ecs_handler.Args{Forward: tc.client, Send: !tc.client})
			require.NoError(t, err)
			chain := []*sequence.ChainNode{{RE: handler}, {RE: c}}
			if tc.cacheFirst {
				chain[0], chain[1] = chain[1], chain[0]
			}
			upstream := sequence.ExecutableFunc(func(_ context.Context, q *query_context.Context) error {
				if q.R() == nil {
					ecs := q.QOpt().Option[0].(*dns.EDNS0_SUBNET)
					q.SetResponse(testReply(q.Q(), ecs.Address.To4()[2]))
				}
				return nil
			})
			chain = append(chain, &sequence.ChainNode{E: upstream})
			for _, ip := range []string{"192.0.2.1", "198.51.100.1"} {
				q := testQuery()
				if tc.client {
					q.SetEdns0(1232, false)
					q.IsEdns0().Option = []dns.EDNS0{testSubnet(ip)}
				}
				ctx := query_context.NewContext(q)
				ctx.ServerMeta.ClientAddr = netip.MustParseAddr(ip)
				w := sequence.NewChainWalker(chain, nil)
				require.NoError(t, w.ExecNext(t.Context(), ctx))
				require.Equal(t, net.ParseIP(ip).To4()[2], ctx.R().Answer[0].(*dns.A).A.To4()[3], "wrong subnet for %s", ip)
			}
		})
	}
}

func BenchmarkCacheKey(b *testing.B) {
	q := query_context.NewContext(testQuery())
	for _, name := range []string{"Plain", "ECS"} {
		if name == "ECS" {
			q.QOpt().Option = []dns.EDNS0{testSubnet("192.0.2.1")}
		}
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				getMsgKey(q.Q())
			}
		})
	}
}

func BenchmarkCacheHit(b *testing.B) {
	benchmarkCacheHit(b, false)
}

func BenchmarkCacheHitECS(b *testing.B) {
	benchmarkCacheHit(b, true)
}

func benchmarkCacheHit(b *testing.B, ecs bool) {
	c := NewCache(&Args{}, Opts{})
	defer c.Close()
	ctx := query_context.NewContext(testQuery())
	if ecs {
		ctx.QOpt().Option = []dns.EDNS0{testSubnet("192.0.2.1")}
	}
	c.saveResponse(getMsgKey(ctx.Q()), testReply(ctx.Q(), 1))
	b.ReportAllocs()
	for b.Loop() {
		ctx.SetResponse(nil)
		if err := c.Exec(b.Context(), ctx, sequence.ChainWalker{}); err != nil || ctx.R() == nil {
			b.Fatal("expected a hit", err)
		}
	}
}

func TestCacheECSKey(t *testing.T) {
	q := testQuery().SetEdns0(1232, false)
	plain := getMsgKey(q)
	opt := q.IsEdns0()
	keyFor := func(ip string, family uint16, mask uint8) string {
		e := testSubnet(ip)
		e.Family, e.SourceNetmask = family, mask
		opt.Option = []dns.EDNS0{e}
		return getMsgKey(q)
	}
	v4 := keyFor("192.0.2.1", 1, 25)
	require.NotEmpty(t, v4)
	require.Equal(t, v4, keyFor("192.0.2.127", 1, 25))
	require.NotEqual(t, v4, keyFor("192.0.2.128", 1, 25))
	require.NotEqual(t, v4, keyFor("192.0.2.1", 1, 24))
	require.NotEqual(t, plain, keyFor("0.0.0.0", 1, 0))
	v6 := keyFor("2001:db8::1", 2, 65)
	require.NotEmpty(t, v6)
	require.Equal(t, v6, keyFor("2001:db8::ff", 2, 65))
	require.NotEqual(t, v6, keyFor("2001:db8:0:0:8000::", 2, 65))
	require.Empty(t, keyFor("2001:db8::", 1, 24))
	require.Empty(t, keyFor("192.0.2.1", 1, 33))
	require.Empty(t, keyFor("2001:db8::", 2, 129))
	opt.Option = []dns.EDNS0{testSubnet("192.0.2.1"), testSubnet("192.0.2.2")}
	require.Empty(t, getMsgKey(q))
}

func TestCacheECSRestore(t *testing.T) {
	c := NewCache(&Args{}, Opts{})
	defer c.Close()
	query := func(ip string) *query_context.Context {
		ctx := query_context.NewContext(testQuery())
		ctx.QOpt().Option = []dns.EDNS0{testSubnet(ip)}
		return ctx
	}
	upstream := sequence.ExecutableFunc(func(_ context.Context, ctx *query_context.Context) error {
		r := testReply(ctx.Q(), 1).SetEdns0(1232, false)
		e := testSubnet("192.0.2.0")
		e.SourceScope = 20
		r.IsEdns0().Option = []dns.EDNS0{e, &dns.EDNS0_NSID{Code: dns.EDNS0NSID}}
		ctx.SetResponse(r)
		return nil
	})
	next := sequence.NewChainWalker([]*sequence.ChainNode{{E: upstream}}, nil)
	require.NoError(t, c.Exec(t.Context(), query("192.0.2.11"), next))
	var buf bytes.Buffer
	_, err := c.writeDump(&buf)
	require.NoError(t, err)
	c.backend.Flush()
	_, err = c.readDump(&buf)
	require.NoError(t, err)

	hit := query("192.0.2.77")
	require.NoError(t, c.Exec(t.Context(), hit, sequence.ChainWalker{}))
	require.NotNil(t, hit.R())
	require.NotNil(t, hit.UpstreamOpt())
	require.Len(t, hit.UpstreamOpt().Option, 1)
	require.Equal(t, uint8(20), hit.UpstreamOpt().Option[0].(*dns.EDNS0_SUBNET).SourceScope)
	for _, miss := range []*query_context.Context{query("192.0.3.1"), query_context.NewContext(testQuery())} {
		require.NoError(t, c.Exec(t.Context(), miss, sequence.ChainWalker{}))
		require.Nil(t, miss.R())
	}
}

func TestCacheRejectsUnpartitionedDump(t *testing.T) {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Name = "mosdns_cache_v2"
	require.NoError(t, w.Close())
	c := NewCache(&Args{}, Opts{})
	defer c.Close()
	_, err := c.readDump(&buf)
	require.Error(t, err)
}

func TestCacheDownstreamECS(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := NewCache(&Args{LazyCacheTTL: 600}, Opts{})
		defer c.Close()
		k := getMsgKey(testQuery())
		upstream := sequence.ExecutableFunc(func(_ context.Context, ctx *query_context.Context) error {
			if ctx.R() == nil {
				ctx.QOpt().Option = []dns.EDNS0{testSubnet("192.0.2.1")}
				ctx.SetResponse(testReply(ctx.Q(), 2))
			}
			return nil
		})
		branch := sequence.ExecutableFunc(func(ctx context.Context, q *query_context.Context) error {
			b := q.Copy()
			if err := upstream.Exec(ctx, b); err != nil {
				return err
			}
			q.AdoptResponse(b)
			return nil
		})
		next := sequence.NewChainWalker([]*sequence.ChainNode{{E: branch}}, nil)
		require.NoError(t, c.Exec(t.Context(), query_context.NewContext(testQuery()), next))
		require.Zero(t, c.backend.Len(), "fallback's ECS answer leaked into a plain entry")
		c.saveResponse(k, testReply(testQuery(), 1))
		time.Sleep(61 * time.Second)
		next = sequence.NewChainWalker([]*sequence.ChainNode{{E: upstream}}, nil)
		require.NoError(t, c.Exec(t.Context(), query_context.NewContext(testQuery()), next))
		synctest.Wait()
		_, stale := getRespFromCache(k, c.backend, true, expiredMsgTtl)
		require.True(t, stale, "ECS refresh replaced a plain entry")
	})
}

func TestCacheHitCopiesResponse(t *testing.T) {
	q := testQuery()
	r := testReply(q, 1)
	r.Compress = true
	hit := copyHit(r)
	hit.Question[0].Name = "changed.test."
	hit.Answer[0].Header().Ttl = 1
	hit.Answer[0].(*dns.A).A.To4()[3] = 2
	hit.Answer[0] = nil
	require.True(t, hit.Compress)
	require.Equal(t, q.Question[0], r.Question[0])
	require.Equal(t, uint32(60), r.Answer[0].Header().Ttl)
	require.Equal(t, byte(1), r.Answer[0].(*dns.A).A.To4()[3])
}

func TestCacheECSBranch(t *testing.T) {
	for _, tc := range []struct {
		name            string
		ip              string
		nested, wantHit bool
	}{
		{"inherited", "192.0.2.1", false, true},
		{"same network", "192.0.2.254", false, true},
		{"changed", "192.0.3.1", false, false},
		{"removed", "", false, false},
		{"nested change", "192.0.3.1", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := NewCache(&Args{}, Opts{})
			defer c.Close()
			q := query_context.NewContext(testQuery())
			q.QOpt().Option = []dns.EDNS0{testSubnet("192.0.2.1")}
			branch := q.Copy()
			if tc.ip == "" {
				branch.QOpt().Option = nil
			} else {
				branch.QOpt().Option = []dns.EDNS0{testSubnet(tc.ip)}
			}
			branch.SetResponse(testReply(branch.Q(), 1))
			if tc.nested {
				middle := q.Copy()
				middle.AdoptResponse(branch)
				branch = middle
			}
			q.AdoptResponse(branch)
			k := getMsgKey(q.Q())
			c.saveContextResponse(k, q)
			hit, _ := getRespFromCache(k, c.backend, false, 0)
			require.Equal(t, tc.wantHit, hit != nil)
		})
	}
}

func TestCacheDumpKeepsSharedOPTImmutable(t *testing.T) {
	c := NewCache(&Args{}, Opts{})
	defer c.Close()
	q := query_context.NewContext(testQuery())
	e := testSubnet("192.0.2.0")
	q.QOpt().Option = []dns.EDNS0{e}
	k := getMsgKey(q.Q())
	c.storeResponse(k, testReply(q.Q(), 1), e)
	v, _, _ := c.backend.Get(key(k))
	// A sentinel makes Pack's write visible even without the race detector.
	opt := v.resp.IsEdns0()
	opt.SetExtendedRcode(dns.RcodeBadVers)
	start := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-start
		for range 500 {
			copyHit(v.resp)
		}
	}()
	close(start)
	var dump bytes.Buffer
	_, err := c.writeDump(&dump)
	<-done
	require.NoError(t, err)
	require.EqualValues(t, dns.RcodeBadVers, opt.ExtendedRcode())
}

// Include the client's subnet and the upstream's ECS scope on every hit.
func BenchmarkCacheHitECSScope(b *testing.B) {
	c := NewCache(&Args{}, Opts{})
	defer c.Close()
	ctx := query_context.NewContext(testQuery())
	ctx.QOpt().Option = []dns.EDNS0{testSubnet("192.0.2.1")}
	e := testSubnet("192.0.2.0")
	e.SourceScope = 20
	c.storeResponse(getMsgKey(ctx.Q()), testReply(ctx.Q(), 1), e)
	b.ReportAllocs()
	for b.Loop() {
		ctx.SetResponse(nil)
		if err := c.Exec(b.Context(), ctx, sequence.ChainWalker{}); err != nil || ctx.UpstreamOpt() == nil {
			b.Fatal("expected an ECS hit", err)
		}
	}
}

func TestCacheHitIsolatesECSAddress(t *testing.T) {
	for _, mode := range []string{"single", "multiple", "negative"} {
		t.Run(mode, func(t *testing.T) {
			q := testQuery()
			r := testReply(q, 1).SetEdns0(1232, false)
			e := testSubnet("192.0.2.0")
			r.IsEdns0().Option = []dns.EDNS0{e}
			switch mode {
			case "multiple":
				r.Answer = append(r.Answer, testReply(q, 2).Answer[0])
			case "negative":
				r.Answer = nil
				r.Rcode = dns.RcodeNameError
				r.Ns = []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: "test.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60}}}
			}
			hit := copyHit(r)
			hit.IsEdns0().Option[0].(*dns.EDNS0_SUBNET).Address.To4()[2]++
			require.Equal(t, byte(2), e.Address.To4()[2])
		})
	}
}

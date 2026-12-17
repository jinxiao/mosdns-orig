package data_provider_test

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/plugin/data_provider/domain_set"
	"github.com/IrineSistiana/mosdns/v5/plugin/data_provider/geodata"
	"github.com/IrineSistiana/mosdns/v5/plugin/data_provider/ip_set"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence"
	"github.com/IrineSistiana/mosdns/v5/plugin/matcher/qname"
	"github.com/IrineSistiana/mosdns/v5/plugin/matcher/resp_ip"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestQueryMatcherAllocations(t *testing.T) {
	file := filepath.Join(t.TempDir(), "sites.dat")
	rules := [][]byte{site(2, "cn"), site(2, "deep.example.test"), site(1, `^cdn[0-9]+\.test$`)}
	for range 512 {
		rules = append(rules, site(2, "example.org"))
	}
	require.NoError(t, os.WriteFile(file, codeFirst("cn", rules...), 0600))
	sites, err := domain_set.NewDomainSet(nil, &domain_set.Args{GeoSite: []geodata.Source{{File: file, Tags: []string{"cn"}}}})
	require.NoError(t, err)
	defer sites.Close()
	ips, err := ip_set.NewIPSet(nil, &ip_set.Args{IPs: []string{"192.0.2.0/24"}})
	require.NoError(t, err)
	defer ips.Close()
	bq := sequence.NewBQ(coremain.NewTestMosdnsWithPlugins(map[string]any{"sites": sites, "ips": ips}), nil)
	ctx := t.Context()
	check := func(m sequence.Matcher, q *query_context.Context, want bool) {
		t.Helper()
		allocs := testing.AllocsPerRun(100, func() {
			got, err := m.Match(ctx, q)
			if err != nil || got != want {
				t.Fatalf("got %v, %v, want %v", got, err, want)
			}
		})
		require.Zero(t, allocs)
	}
	for _, exp := range []string{"", "$sites", "$sites full:extra.test"} {
		m, err := qname.QuickSetup(bq, exp)
		require.NoError(t, err)
		for name, want := range map[string]bool{
			"www.example.org.": true, "a.b.deep.example.test.": true, "other.example.test.": false,
			"foo.cn.": true, "cn.": true, ".": false, "miss.invalid.": false, "extra.test.": strings.Contains(exp, "extra"),
		} {
			q := query_context.NewContext(new(dns.Msg).SetQuestion(name, dns.TypeA))
			check(m, q, exp != "" && want)
		}
	}
	for _, exp := range []string{"", "$ips", "$ips 203.0.113.0/24"} {
		m, err := resp_ip.QuickSetup(bq, exp)
		require.NoError(t, err)
		for addr, want := range map[string]bool{"192.0.2.1": true, "198.51.100.1": false, "203.0.113.1": strings.Contains(exp, "203")} {
			q := query_context.NewContext(new(dns.Msg).SetQuestion("test.", dns.TypeA))
			r := new(dns.Msg).SetReply(q.Q())
			r.Answer = []dns.RR{&dns.A{A: net.ParseIP(addr)}}
			q.SetResponse(r)
			check(m, q, exp != "" && want)
		}
	}
}

// Use the same input files on both revisions. Validate classifications
// before timing so a change in results cannot look like a speedup.
func BenchmarkGeoSiteQuery(b *testing.B) {
	dir := os.Getenv("MOSDNS_GEODATA_DIR")
	if dir == "" {
		b.Skip("set MOSDNS_GEODATA_DIR to a directory with geosite.dat and query samples")
	}
	sites, err := domain_set.NewDomainSet(nil, &domain_set.Args{GeoSite: []geodata.Source{{File: filepath.Join(dir, "geosite.dat"), Tags: []string{"cn"}}}})
	require.NoError(b, err)
	defer sites.Close()
	bq := sequence.NewBQ(coremain.NewTestMosdnsWithPlugins(map[string]any{"sites": sites}), nil)
	m, err := qname.QuickSetup(bq, "$sites")
	require.NoError(b, err)
	for _, kind := range []string{"hit", "miss"} {
		b.Run(kind, func(b *testing.B) {
			data, err := os.ReadFile(filepath.Join(dir, kind+".txt"))
			require.NoError(b, err)
			ctx := b.Context()
			want := kind == "hit"
			var queries []*query_context.Context
			for _, name := range strings.Fields(string(data)) {
				q := query_context.NewContext(new(dns.Msg).SetQuestion(name, dns.TypeA))
				if ok, err := m.Match(ctx, q); err != nil || ok != want {
					b.Fatalf("unexpected %s result for %q: %v, %v", kind, name, ok, err)
				}
				queries = append(queries, q)
			}
			require.NotEmpty(b, queries)
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				if ok, err := m.Match(ctx, queries[i]); err != nil || ok != want {
					b.Fatal("query result changed")
				}
				i++
				if i == len(queries) {
					i = 0
				}
			}
		})
	}
}

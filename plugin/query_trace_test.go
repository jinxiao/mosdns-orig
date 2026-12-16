package plugin

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
	"github.com/IrineSistiana/mosdns/v5/pkg/server"
	"github.com/IrineSistiana/mosdns/v5/pkg/server_handler"
	forward "github.com/IrineSistiana/mosdns/v5/plugin/executable/forward"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func traceQuery(h server.Handler, name, client string) (int, error) {
	q := new(dns.Msg).SetQuestion(name, dns.TypeA)
	meta := server.QueryMeta{ClientAddr: netip.MustParseAddr(client)}
	payload := h.Handle(context.Background(), q, meta, pool.PackBuffer)
	if payload == nil {
		return 0, fmt.Errorf("no response for %s", name)
	}
	defer pool.ReleaseBuf(payload)
	r := new(dns.Msg)
	err := r.Unpack(*payload)
	return r.Rcode, err
}

func TestQueryTrace(t *testing.T) {
	doh := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		wire, err := base64.RawURLEncoding.DecodeString(req.URL.Query().Get("dns"))
		q := new(dns.Msg)
		if err != nil || q.Unpack(wire) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		r := new(dns.Msg).SetRcode(q, dns.RcodeNameError)
		answer, _ := r.Pack()
		w.Write(answer)
	}))
	defer doh.Close()
	core, logs := observer.New(zap.InfoLevel)
	logger := zap.New(core)
	f, err := forward.NewForward(&forward.Args{Upstreams: []forward.UpstreamConfig{
		{Addr: doh.URL + "/secret-path", InsecureSkipVerify: true},
	}}, forward.Opts{Logger: logger.Named("remote")})
	require.NoError(t, err)
	defer f.Close()
	m := coremain.NewTestMosdnsWithPlugins(map[string]any{"remote": f})
	bq := sequence.NewBQ(m, logger.Named("main"))
	s, err := sequence.NewSequence(bq, []sequence.RuleArgs{
		{Matches: []string{"qname full:check.test"}, Exec: "query_trace"},
		{Matches: []string{"qtype 28"}, Exec: "query_summary secret-argument"},
		{Exec: "cache"},
		{Matches: []string{"has_resp"}, Exec: "accept"},
		{Exec: "$remote"},
	})
	require.NoError(t, err)
	defer s.Close()
	h := server_handler.NewEntryHandler(server_handler.EntryHandlerOpts{Entry: s})
	for range 2 {
		code, err := traceQuery(h, "check.test.", "127.0.0.1")
		require.NoError(t, err)
		require.Equal(t, dns.RcodeNameError, code)
	}

	states := logs.FilterMessage("trace cache").All()
	require.Len(t, states, 2)
	require.Equal(t, "miss", states[0].ContextMap()["result"])
	require.Equal(t, "hit", states[1].ContextMap()["result"])
	selected := logs.FilterMessage("trace selected").All()
	require.Len(t, selected, 1)
	require.Equal(t, states[0].ContextMap()["uqid"], selected[0].ContextMap()["uqid"])
	require.Equal(t, int64(0), selected[0].ContextMap()["index"])
	require.NotContains(t, fmt.Sprint(logs.All()), "secret-")
	rules := logs.FilterMessage("trace rule")
	require.NotEmpty(t, rules.FilterField(zap.String("result", "skip")).All())
	require.NotEmpty(t, rules.FilterField(zap.String("exec", "accept")).All())
	results := logs.FilterMessage("trace result").All()
	require.Len(t, results, 2)
	for _, r := range results {
		require.Equal(t, int64(dns.RcodeNameError), r.ContextMap()["rcode"])
		require.Contains(t, r.ContextMap(), "elapsed")
	}
}

func TestQueryTraceIsolation(t *testing.T) {
	core, logs := observer.New(zap.DebugLevel)
	bq := sequence.NewBQ(coremain.NewTestMosdnsWithPlugins(nil), zap.New(core))
	for _, enabled := range []bool{false, true} {
		var rules []sequence.RuleArgs
		if enabled {
			rules = append(rules, sequence.RuleArgs{Matches: []string{"client_ip 192.0.2.1"}, Exec: "query_trace"})
		}
		rules = append(rules, sequence.RuleArgs{Exec: "reject 3"})
		s, err := sequence.NewSequence(bq, rules)
		require.NoError(t, err)
		h := server_handler.NewEntryHandler(server_handler.EntryHandlerOpts{Entry: s})
		var wg sync.WaitGroup
		for i := range 32 {
			wg.Go(func() {
				client := fmt.Sprintf("192.0.2.%d", i%2+1)
				rcode, err := traceQuery(h, fmt.Sprintf("q%d.test.", i), client)
				if err != nil || rcode != dns.RcodeNameError {
					t.Errorf("query %d: rcode=%d err=%v", i, rcode, err)
				}
			})
		}
		wg.Wait()
		require.NoError(t, s.Close())
		if !enabled {
			require.Zero(t, logs.Len())
			continue
		}
		queries := make(map[any]any)
		for _, event := range logs.TakeAll() {
			fields := event.ContextMap()
			require.Equal(t, "192.0.2.1", fields["client"])
			id := fields["uqid"]
			switch event.Message {
			case "trace rule":
				queries[id] = fields["qname"]
			case "trace result":
				require.Equal(t, queries[id], fields["qname"])
			}
		}
		require.Len(t, queries, 16)
	}
}

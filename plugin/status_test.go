package plugin

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/pkg/status"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func statusRouter(t *testing.T, cfg *coremain.Config) http.Handler {
	t.Helper()
	cfg.Log.Level = "error"
	m, err := coremain.NewMosdns(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { m.CloseWithErr(nil); m.GetSafeClose().WaitClosed() })
	return m.GetAPIRouter()
}

func statusRequest(router http.Handler, path, body string) *httptest.ResponseRecorder {
	method := http.MethodGet
	if body != "" {
		method = http.MethodPost
	}
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	return w
}

func TestStatusGraphAndTrace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`
plugins:
  - tag: hidden
    type: sequence
    args:
      - exec: reject
  - tag: local
    type: domain_set
    args:
      exps: [example.test]
  - tag: domestic
    type: sequence
    args:
      - exec: black_hole 192.0.2.12 2001:db8::12
      - exec: return
`), 0600))
	cfg := &coremain.Config{API: coremain.APIConfig{HTTP: "127.0.0.1:0"}, Include: []string{path}, Plugins: []coremain.PluginConfig{
		{Tag: "main", Type: "sequence", Args: &sequence.Args{
			{Exec: "cache 1024"},
			{Matches: []string{"has_resp"}, Exec: "accept"},
			{Matches: []string{"qname $local"}, Exec: "jump domestic"},
			{Matches: []string{"has_resp"}, Exec: "accept"},
			{Matches: []string{"qname full:secret.test"}, Exec: "forward https://127.0.0.1/secret-url"},
			{Exec: "reject 3"},
		}},
		{Tag: "udp", Type: "udp_server", Args: map[string]any{"entry": "main", "listen": "127.0.0.1:0"}},
		{Tag: "tcp", Type: "tcp_server", Args: map[string]any{"entry": "domestic", "listen": "127.0.0.1:0"}},
	}}
	router := statusRouter(t, cfg)
	for _, path := range []string{"/status", "/status/", "/status/app.js", "/status/flow.js", "/status/style.css"} {
		w := statusRequest(router, path, "")
		require.Equal(t, 200, w.Code)
		require.Contains(t, w.Header().Get("Content-Security-Policy"), "default-src 'self'")
		require.Greater(t, w.Body.Len(), 500)
	}
	w := statusRequest(router, "/status/graph", "")
	require.Equal(t, 200, w.Code)
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	graph := w.Body.String()
	for _, part := range []string{`"target":"domestic"`, `"action":"jump"`, `"qname $local"`, `"type":"tcp_server"`, `"type":"udp_server"`} {
		require.Contains(t, graph, part)
	}
	for _, part := range []string{"secret", "hidden", "192.0.2.12", "127.0.0.1", "example.test"} {
		require.NotContains(t, graph, part)
	}
	trace := func(entry int, name, kind string) string {
		body := fmt.Sprintf(`{"entry":%d,"name":%q,"type":%q}`, entry, name, kind)
		w := statusRequest(router, "/status/trace", body)
		require.Equal(t, 200, w.Code)
		require.True(t, json.Valid(w.Body.Bytes()))
		require.NotContains(t, w.Body.String(), "secret")
		return w.Body.String()
	}
	first := trace(0, "www.EXAMPLE.test.", "A")
	require.Contains(t, first, `"source":{"kind":"local"}`)
	require.Contains(t, first, `"answers":["192.0.2.12"]`)
	require.Contains(t, first, `"plugin":"domestic"`)
	require.Contains(t, first, `"result":"skip"`)
	require.Contains(t, first, `"result":"miss"`)
	require.NotContains(t, first, `"index":5`)
	second := trace(0, "www.example.test", "A")
	require.Contains(t, second, `"result":"hit"`)
	require.Contains(t, second, `"source":{"kind":"cache"`)
	require.NotContains(t, second, "domestic")
	require.Contains(t, trace(0, "other.invalid", "A"), `"rcode":"NXDOMAIN"`)
	require.Contains(t, trace(1, "other.invalid", "AAAA"), "2001:db8::12")
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() {
			for n := range 10 {
				name := fmt.Sprintf("t%d-%d.example.test", i, n)
				w := statusRequest(router, "/status/trace", fmt.Sprintf(`{"entry":0,"name":%q,"type":"A"}`, name))
				if w.Code != 200 || !strings.Contains(w.Body.String(), name+".") || strings.Count(w.Body.String(), `"plugin":"domestic"`) != 2 {
					t.Errorf("trace isolation: %s", w.Body.String())
					return
				}
			}
		})
	}
	wg.Wait()
}

func TestStatusFallbackAndForward(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg).SetReply(q)
		r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 3)}}
		w.WriteMsg(r)
	})}
	go server.ActivateAndServe()
	t.Cleanup(func() { server.Shutdown(); pc.Close() })
	cfg := &coremain.Config{API: coremain.APIConfig{HTTP: "127.0.0.1:0"}, Plugins: []coremain.PluginConfig{
		{Tag: "empty", Type: "sequence", Args: &sequence.Args{{Exec: "return"}}},
		{Tag: "remote", Type: "forward", Args: map[string]any{"upstreams": []map[string]string{{"tag": "resolver", "addr": pc.LocalAddr().String()}}}},
		{Tag: "choose", Type: "fallback", Args: map[string]string{"primary": "empty", "secondary": "remote"}},
		{Tag: "udp", Type: "udp_server", Args: map[string]string{"entry": "choose", "listen": "127.0.0.1:0"}},
		{Tag: "tcp", Type: "tcp_server", Args: map[string]string{"entry": "remote", "listen": "127.0.0.1:0"}},
	}}
	router := statusRouter(t, cfg)
	graph := statusRequest(router, "/status/graph", "").Body.String()
	require.Contains(t, graph, `"primary":"empty","secondary":"remote"`)
	require.Contains(t, graph, `"upstreams":["resolver"]`)
	require.NotContains(t, graph, pc.LocalAddr().String())
	for i := range 2 {
		w := statusRequest(router, "/status/trace", fmt.Sprintf(`{"name":"example.test","entry":%d,"type":"A"}`, i))
		require.Equal(t, 200, w.Code)
		reply := w.Body.String()
		require.Contains(t, reply, `"kind":"selected"`)
		require.Contains(t, reply, `"source":{"kind":"upstream","plugin":"remote","tag":"resolver","index":0}`)
		require.Contains(t, reply, "192.0.2.3")
		require.NotContains(t, reply, pc.LocalAddr().String())
		if i == 0 {
			require.Contains(t, reply, `"result":"selected","branch":"secondary"`)
		} else {
			require.NotContains(t, reply, `"branch"`)
		}
	}

	// A subsequent forward, local replacement, or drop must supersede
	// the first selection even though its events remain in the trace.
	cfg = &coremain.Config{API: coremain.APIConfig{HTTP: "127.0.0.1:0", StatusDetails: true}, Plugins: []coremain.PluginConfig{
		{Tag: "remote", Type: "forward", Args: map[string]any{"upstreams": []map[string]string{
			{"tag": "first", "addr": pc.LocalAddr().String()},
			{"tag": "second", "addr": "udp://user:secret@" + pc.LocalAddr().String() + "/private?token=test"},
		}}},
		{Tag: "main", Type: "sequence", Args: &sequence.Args{
			{Exec: "$remote first"},
			{Matches: []string{"qname retry.test"}, Exec: "$remote second"},
			{Matches: []string{"qname local.test"}, Exec: "black_hole 192.0.2.4"},
			{Matches: []string{"qname drop.test"}, Exec: "drop_resp"},
			{Matches: []string{"qname inline.test"}, Exec: "forward " + pc.LocalAddr().String()},
		}},
		{Tag: "udp", Type: "udp_server", Args: map[string]string{"entry": "main", "listen": "127.0.0.1:0"}},
	}}
	router = statusRouter(t, cfg)
	for name, want := range map[string]string{
		"retry.test":  `{"kind":"upstream","plugin":"remote","tag":"second","index":1,"address":"udp://` + pc.LocalAddr().String() + `"}`,
		"inline.test": `{"kind":"upstream","plugin":"main.r4","index":0,"address":"udp://` + pc.LocalAddr().String() + `"}`,
		"local.test":  `{"kind":"local"}`,
		"drop.test":   `{"kind":"entry"}`,
	} {
		w := statusRequest(router, "/status/trace", fmt.Sprintf(`{"entry":0,"name":%q}`, name))
		require.Equal(t, 200, w.Code)
		var out struct{ Source json.RawMessage }
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out))
		require.JSONEq(t, want, string(out.Source), name)
		require.NotContains(t, w.Body.String(), "secret")
		require.Contains(t, w.Body.String(), `"tag":"first"`)
	}
}

func TestStatusDetails(t *testing.T) {
	// A tiny GeoSite group containing one domain. Neither the domain nor the
	// filename should be included in the summary.
	site := filepath.Join(t.TempDir(), "hidden.dat")
	require.NoError(t, os.WriteFile(site, []byte("\x0a\x17\x0a\x06GOOGLE\x12\x0d\x08\x03\x12\x09hide.test"), 0600))
	for _, enabled := range []bool{false, true} {
		cfg := &coremain.Config{API: coremain.APIConfig{HTTP: "127.0.0.1:0", StatusDetails: enabled}, Plugins: []coremain.PluginConfig{
			{Tag: "special", Type: "domain_set", Args: map[string]any{"exps": []string{"full:first.test", "domain:other.test"}, "geosite": []map[string]any{{"file": site, "tags": []string{"google"}}}}},
			{Tag: "upstream", Type: "forward", Args: map[string]any{"upstreams": []map[string]string{
				{"tag": "wan", "addr": "192.0.2.1:53"},
				{"tag": "crypt", "addr": "https://user:secret@127.0.0.1/private?token=secret#fragment"},
				{"tag": "unused", "addr": "192.0.2.99:5353"},
			}}},
			{Tag: "filter", Type: "sequence", Args: &sequence.Args{{Matches: []string{"resp_ip 127.0.0.1/32"}, Exec: "drop_resp"}}},
			{Tag: "primary", Type: "sequence", Args: &sequence.Args{
				{Exec: "$upstream wan"},
				{Matches: []string{"resp_ip 127.0.0.1/32"}, Exec: "$upstream crypt"},
				{Exec: "$filter"},
			}},
			{Tag: "backup", Type: "sequence", Args: &sequence.Args{{Exec: "forward https://127.0.0.2/private?token=secret"}}},
			{Tag: "choose", Type: "fallback", Args: map[string]any{"primary": "primary", "secondary": "backup", "threshold": 800, "always_standby": false}},
			{Tag: "main", Type: "sequence", Args: &sequence.Args{{Matches: []string{"qname $special", "!client_ip 2001:db8::/32"}, Exec: "$choose"}}},
			{Tag: "udp", Type: "udp_server", Args: map[string]string{"entry": "main", "listen": "127.0.0.1:0"}},
			{Tag: "tcp", Type: "tcp_server", Args: map[string]string{"entry": "main", "listen": "127.0.0.1:0"}},
		}}
		router := statusRouter(t, cfg)
		graph := statusRequest(router, "/status/graph", "").Body.String()
		require.JSONEq(t, graph, statusRequest(router, "/status/graph?details=true&status_details=true", "").Body.String())
		for _, v := range []string{"192.0.2.99", "private", "secret", "token", "fragment", "user", "hidden", "hide.test", site} {
			require.NotContains(t, graph, v)
		}
		var g struct {
			Details     bool
			Plugins     map[string]status.Plugin
			DomainRules map[string][]string
		}
		require.NoError(t, json.Unmarshal([]byte(graph), &g))
		require.Equal(t, enabled, g.Details)
		require.Empty(t, g.Plugins["upstream"].Endpoints)
		require.Equal(t, []string{"resp_ip"}, g.Plugins["filter"].Rules[0].Matches)
		if !enabled {
			for _, v := range []string{"details", "conditions", "endpoints", "domainSets", "domainRules", "first.test", "other.test", "thresholdMs", "google", "192.0.2.1", "127.0.0.", "2001:db8"} {
				require.NotContains(t, graph, v)
			}
			continue
		}
		require.Equal(t, map[string][]string{"special": {"full:first.test", "domain:other.test"}}, g.DomainRules)
		main := g.Plugins["main"].Rules[0]
		require.Equal(t, []string{"qname $special", "!client_ip 2001:db8::/32"}, main.Conditions)
		require.Equal(t, []*status.DomainSet{{Tag: "special", GeoSite: []string{"google"}, Explicit: 2}}, main.DomainSets)
		require.Equal(t, &status.Fallback{ThresholdMS: 800}, g.Plugins["choose"].Fallback)
		require.Contains(t, graph, `"alwaysStandby":false`)
		primary := g.Plugins["primary"].Rules
		require.Equal(t, []status.Endpoint{{Tag: "wan", Address: "udp://192.0.2.1:53"}}, primary[0].Endpoints)
		require.Equal(t, []status.Endpoint{{Tag: "crypt", Address: "https://127.0.0.1"}}, primary[1].Endpoints)
		require.Equal(t, []string{"resp_ip 127.0.0.1/32"}, primary[1].Conditions)
		require.Equal(t, primary[1].Conditions, g.Plugins["filter"].Rules[0].Conditions)
		require.Equal(t, []status.Endpoint{{Address: "https://127.0.0.2"}}, g.Plugins["backup"].Rules[0].Endpoints)
	}
}

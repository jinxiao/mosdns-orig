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
	require.Contains(t, first, `"answers":["192.0.2.12"]`)
	require.Contains(t, first, `"plugin":"domestic"`)
	require.Contains(t, first, `"result":"skip"`)
	require.Contains(t, first, `"result":"miss"`)
	require.NotContains(t, first, `"index":5`)
	second := trace(0, "www.example.test", "A")
	require.Contains(t, second, `"result":"hit"`)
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
		require.Contains(t, reply, `"tag":"resolver"`)
		require.Contains(t, reply, "192.0.2.3")
		require.NotContains(t, reply, pc.LocalAddr().String())
		if i == 0 {
			require.Contains(t, reply, `"result":"selected","branch":"secondary"`)
		} else {
			require.NotContains(t, reply, `"branch"`)
		}
	}
}

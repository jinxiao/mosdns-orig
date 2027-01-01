package status

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/go-chi/chi/v5"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestTraceValidation(t *testing.T) {
	s := New()
	s.AddEntry("udp", "main", func(context.Context, *query_context.Context) *dns.Msg {
		t.Fatal("invalid request executed")
		return nil
	})
	router := chi.NewRouter()
	s.Mount(router)
	post := func(body, contentType, origin string) int {
		req := httptest.NewRequest(http.MethodPost, "/status/trace", strings.NewReader(body))
		req.Header.Set("Content-Type", contentType)
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w.Code
	}
	const valid = `{"entry":0,"name":"example.org","type":"A"}`
	require.Equal(t, 403, post(valid, "application/json", "https://other.invalid"))
	require.Equal(t, 415, post(valid, "text/plain", ""))
	for _, body := range []string{"{}", valid + valid, strings.Repeat(" ", 2048) + valid, strings.Replace(valid, "0", "1", 1), strings.Replace(valid, "A", "ANY", 1), strings.Replace(valid, "example.org", "http://host", 1), strings.Replace(valid, "entry", "plugin", 1)} {
		require.Equal(t, 400, post(body, "application/json", ""), body)
	}
	for range cap(s.slots) {
		s.slots <- struct{}{}
	}
	require.Equal(t, 429, post(valid, "application/json", ""))
}

func TestDomainName(t *testing.T) {
	for _, bad := range []string{"", ".", "..", "a..b", "a.test..", "https://example.com", "a b", "1.2.3.4", "::1", "example.test:53", "a/b", "a\\b", strings.Repeat("a", 64) + ".org"} {
		require.Empty(t, domainName(bad), bad)
	}
	require.Equal(t, "xn--fsqu00a.xn--fiqs8s.", domainName("例子.中国"))
	require.Equal(t, "example.org.", domainName(" Example.ORG. "))
}

func TestTraceLimits(t *testing.T) {
	rec := new(recorder)
	log := zap.New(rec)
	for range 1030 {
		log.Info("trace rule", zap.String("sequence", "main"), zap.Int("rule", 0))
	}
	events, truncated := rec.finish()
	require.True(t, truncated)
	require.Len(t, events, 1024)
	log.Info("trace cache")
	again, _ := rec.finish()
	require.Equal(t, events, again)
}

func TestTraceRecords(t *testing.T) {
	const name = "www.example.test."
	const cname = "www.example.test. 300 IN CNAME edge.example.test."
	const addr = "edge.example.test. 60 IN A 192.0.2.1"
	for _, tc := range []struct {
		typ  string
		rrs  []string
		want []record
	}{
		{"A", []string{cname, addr}, []record{{name, "CNAME", 300, "edge.example.test."}, {"edge.example.test.", "A", 60, "192.0.2.1"}}},
		{"A", []string{cname}, []record{{name, "CNAME", 300, "edge.example.test."}}},
		{"AAAA", []string{"www.example.test. 0 IN AAAA 2001:db8::1"}, []record{{name, "AAAA", 0, "2001:db8::1"}}},
		{"CNAME", []string{cname}, []record{{name, "CNAME", 300, "edge.example.test."}}},
		{"NS", []string{"www.example.test. 600 IN NS ns.test."}, []record{{name, "NS", 600, "ns.test."}}},
		{"NS", nil, []record{}},
	} {
		t.Run(tc.typ, func(t *testing.T) {
			s := New()
			calls := 0
			s.AddEntry("udp", "main", func(_ context.Context, q *query_context.Context) *dns.Msg {
				calls++
				require.Equal(t, dns.StringToType[tc.typ], q.QQuestion().Qtype)
				r := new(dns.Msg).SetReply(q.Q())
				for _, line := range tc.rrs {
					rr, err := dns.NewRR(line)
					require.NoError(t, err)
					r.Answer = append(r.Answer, rr)
				}
				q.SetResponse(r)
				return r
			})
			body := `{"entry":0,"name":"www.example.test"}`
			if tc.typ != "A" {
				body = fmt.Sprintf(`{"entry":0,"name":"www.example.test","type":%q}`, tc.typ)
			}
			out := traceRequest(t, s, body)
			require.Equal(t, 1, calls)
			require.Equal(t, tc.typ, out.Type)
			require.Equal(t, tc.want, out.Records)
			require.Len(t, out.Answers, len(tc.want))
			for i, rr := range tc.want {
				require.Equal(t, rr.Value, out.Answers[i])
			}
		})
	}
}

func traceRequest(t *testing.T, s *Service, body string) result {
	t.Helper()
	router := chi.NewRouter()
	s.Mount(router)
	req := httptest.NewRequest(http.MethodPost, "/status/trace", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	require.Equal(t, 200, w.Code)
	var out result
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out))
	return out
}

func TestTraceResponseSource(t *testing.T) {
	s := New()
	s.AddEntry("udp", "main", func(_ context.Context, q *query_context.Context) *dns.Msg {
		r := new(dns.Msg).SetReply(q.Q())
		for range 33 {
			r.Answer = append(r.Answer, &dns.CNAME{Hdr: dns.RR_Header{Name: "example.test.", Rrtype: dns.TypeCNAME}, Target: "alias.test."})
		}
		q.SetResponse(r)
		q.SetResponseSource(query_context.ResponseSource{Kind: "upstream", Tag: "winner"})
		winner := q.Copy()
		q.SetResponse(nil)
		require.Equal(t, "local", q.ResponseSource().Kind)
		q.AdoptResponse(winner)
		q.TraceLogger().Info("trace selected", zap.String("tag", "other"))
		return q.R()
	})
	s.AddEntry("udp", "error", func(_ context.Context, q *query_context.Context) *dns.Msg {
		q.SetResponse(new(dns.Msg).SetReply(q.Q()))
		q.SetResponseSource(query_context.ResponseSource{Kind: "upstream", Tag: "discarded"})
		return new(dns.Msg).SetRcode(q.Q(), dns.RcodeServerFailure)
	})
	out := traceRequest(t, s, `{"entry":0,"name":"example.test"}`)
	require.Equal(t, "winner", out.Source.Tag)
	require.True(t, out.Truncated)
	require.Len(t, out.Records, 32)
	require.Len(t, out.Answers, 32)
	out = traceRequest(t, s, `{"entry":1,"name":"example.test"}`)
	require.Equal(t, query_context.ResponseSource{Kind: "entry"}, out.Source)
	require.Equal(t, "SERVFAIL", out.Rcode)
}

func TestStatusStaticAssetsAndStrictCSP(t *testing.T) {
	s := New()
	router := chi.NewRouter()
	s.Mount(router)

	for _, path := range []string{
		"/status",
		"/status/",
		"/status/app.js",
		"/status/auth.js",
		"/status/cache.js",
		"/status/flow.js",
		"/status/style.css",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		require.Equal(t, http.StatusOK, w.Code, path)
		require.Equal(t, "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'", w.Header().Get("Content-Security-Policy"), path)
		require.Equal(t, "nosniff", w.Header().Get("X-Content-Type-Options"), path)
		require.Equal(t, "no-store", w.Header().Get("Cache-Control"), path)
		require.NotEmpty(t, w.Body.Bytes(), path)
		body := w.Body.String()
		switch path {
		case "/status/auth.js":
			require.Contains(t, body, "export async function initAuth")
			require.Contains(t, body, "export async function authFetch")
		case "/status/cache.js":
			require.Contains(t, body, "export async function initCaches")
		case "/status/":
			require.NotContains(t, body, "style=")
			require.NotContains(t, body, "onclick=")
			require.NotContains(t, body, "<style")
			require.Contains(t, body, `id="authGate"`)
			require.Contains(t, body, `id="cacheBadge"`)
			require.Contains(t, body, `id="caches"`)
		}
	}
}

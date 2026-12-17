package status

import (
	"context"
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

package status

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

func TestUpstreamSnapshots(t *testing.T) {
	for _, details := range []bool{false, true} {
		s := NewWithDetails(details)
		readings := []UpstreamStats{
			{Health: "healthy", Queries: 8, Failures: 3, Timeouts: 2, AvgLatencyMS: 5.75},
			{Health: "disabled"},
		}
		calls := 0
		s.Register("pool", Plugin{
			Upstreams: []string{"dns", ""},
			Endpoints: []Endpoint{
				NewEndpoint("dns", "https://user:pass@example.test/private?q=token"),
				NewEndpoint("", "127.0.0.1:53"),
			},
			UpstreamStats: func(i int) UpstreamStats {
				calls++
				return readings[i]
			},
		})
		s.SetType("pool", "forward")
		s.Register("hidden", Plugin{Upstreams: []string{"hidden"}, UpstreamStats: func(int) UpstreamStats {
			t.Fatal("unreachable group read")
			return UpstreamStats{}
		}})
		s.AddEntry("udp", "pool", nil)
		router := chi.NewRouter()
		s.Mount(router)
		require.Zero(t, calls)
		get := func() string {
			w := httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/status/upstreams?details=true", nil))
			require.Equal(t, http.StatusOK, w.Code)
			require.Equal(t, "application/json", w.Header().Get("Content-Type"))
			require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
			return w.Body.String()
		}
		var first, second string
		if details {
			first = `"address":"https://example.test",`
			second = `"address":"udp://127.0.0.1:53",`
		}
		require.JSONEq(t, `[
			{"plugin":"pool","index":0,"tag":"dns",`+first+`"health":"healthy","queries":8,"failures":3,"timeouts":2,"avgLatencyMs":5.75,"timeoutRate":0.25},
			{"plugin":"pool","index":1,`+second+`"health":"disabled","queries":0,"failures":0,"timeouts":0,"avgLatencyMs":0,"timeoutRate":0}
		]`, get())
		readings[0].Health = "unhealthy"
		require.Contains(t, get(), `"health":"unhealthy"`)
		require.Equal(t, 4, calls)
	}
}

func TestUpstreamSelection(t *testing.T) {
	for _, targets := range [][]string{nil, {"main"}, {"main", "pool"}, {"pool", "main"}} {
		s := NewWithDetails(true)
		var read []int
		s.Register("pool", Plugin{
			Upstreams: []string{"a", "b", "c"},
			Endpoints: []Endpoint{NewEndpoint("a", "a.test"), NewEndpoint("b", "b.test"), NewEndpoint("c", "c.test")},
			UpstreamStats: func(i int) UpstreamStats {
				read = append(read, i)
				return UpstreamStats{Health: "probing"}
			},
		})
		s.Register("main", Plugin{Rules: []Rule{
			{Target: "pool", Upstreams: []string{"c"}},
			{Target: "pool", Upstreams: []string{"a"}},
		}})
		for _, target := range targets {
			s.AddEntry("udp", target, nil)
		}
		router := chi.NewRouter()
		s.Mount(router)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/status/upstreams", nil))
		switch len(targets) {
		case 0:
			require.JSONEq(t, "[]", w.Body.String())
		case 1:
			require.Equal(t, []int{0, 2}, read)
			require.NotContains(t, w.Body.String(), "b.test")
		case 2:
			require.Equal(t, []int{0, 1, 2}, read)
			require.Contains(t, w.Body.String(), "b.test")
		}
	}
}

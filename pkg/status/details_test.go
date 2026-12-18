package status

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEndpointRedaction(t *testing.T) {
	for addr, want := range map[string]string{
		"192.0.2.1:53": "udp://192.0.2.1:53",
		"https://admin:secret@example.test:8443/private?token=secret#frag": "https://example.test:8443",
		"h3://[2001:db8::1]/dns-query":                                     "h3://[2001:db8::1]",
		"tls+pipeline://example.test":                                      "tls+pipeline://example.test",
		"https://[fe80::1%25private]/path":                                 "",
		"https://invalid:port/secret":                                      "",
		"file:///secret":                                                   "",
	} {
		require.Equal(t, Endpoint{Tag: "test", Address: want}, NewEndpoint("test", addr))
	}
}

func TestDirectAndRestrictedForward(t *testing.T) {
	for _, order := range [][]string{{"main", "forward"}, {"forward", "main"}} {
		s := NewWithDetails(true)
		eps := []Endpoint{NewEndpoint("one", "127.0.0.1"), NewEndpoint("two", "127.0.0.2")}
		s.Register("forward", Plugin{Type: "forward", Endpoints: eps})
		tags := []string{"two", "one"}
		require.Equal(t, []Endpoint{eps[1], eps[0]}, s.SelectedEndpoints("forward", tags))
		s.Register("main", Plugin{Type: "sequence", Rules: []Rule{{Target: "forward", Upstreams: tags}}})
		for _, target := range order {
			s.AddEntry(target, target, nil)
		}
		graph, err := json.Marshal(s.graph())
		require.NoError(t, err)
		require.Contains(t, string(graph), "udp://127.0.0.1")
	}
}

func TestDomainRules(t *testing.T) {
	s := NewWithDetails(true)
	rules := []string{"domain:connect.test", "full:a.test", "bare.test", "keyword:needle", `regexp:^foo\.test$`, "中国.测试"}
	s.RegisterDomainSet("shared", append(rules, "full:/private/file", "keyword:secret@host", "regexp:https://secret", `regexp:C:\private`, "full:private?token=secret"), nil)
	s.RegisterDomainSet("unused", []string{"full:private.test"}, nil)
	r := Rule{DomainSets: []*DomainSet{s.DomainSet("shared")}}
	s.Register("main", Plugin{Rules: []Rule{r, r}})
	s.Register("hidden", Plugin{Rules: []Rule{{DomainSets: []*DomainSet{s.DomainSet("unused")}}}})
	s.AddEntry("udp", "main", nil)
	graph, err := json.Marshal(s.graph())
	require.NoError(t, err)
	require.NotContains(t, string(graph), "private")
	require.NotContains(t, string(graph), "secret")
	require.Equal(t, 1, strings.Count(string(graph), "domain:connect.test"))
	var g struct{ DomainRules map[string][]string }
	require.NoError(t, json.Unmarshal(graph, &g))
	require.Equal(t, map[string][]string{"shared": append(rules, "", "", "", "", "")}, g.DomainRules)
}

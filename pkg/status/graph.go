// Package status exposes a redacted view of the live DNS configuration.
package status

import (
	"context"

	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/miekg/dns"
)

type Rule struct {
	Action    string   `json:"action"`
	Target    string   `json:"target,omitempty"`
	Upstreams []string `json:"upstreams,omitempty"`
	Matches   []string `json:"matches,omitempty"`
}

type Plugin struct {
	Type      string   `json:"type"`
	Upstreams []string `json:"upstreams,omitempty"`
	Rules     []Rule   `json:"rules,omitempty"`
	Primary   string   `json:"primary,omitempty"`
	Secondary string   `json:"secondary,omitempty"`
}

type Resolve func(context.Context, *query_context.Context) *dns.Msg

type entry struct {
	Server  string `json:"server"`
	Type    string `json:"type"`
	Target  string `json:"target"`
	resolve Resolve
}

// Service is populated during plugin initialization, before HTTP starts.
// Keep only public labels, never raw plugin arguments or upstream addresses.
type Service struct {
	entries []entry
	plugins map[string]Plugin
	slots   chan struct{}
}

func New() *Service {
	return &Service{plugins: make(map[string]Plugin), entries: []entry{}, slots: make(chan struct{}, 4)}
}

func (s *Service) Register(tag string, p Plugin) {
	s.plugins[tag] = p
}

func (s *Service) PluginType(tag string) string { return s.plugins[tag].Type }

func (s *Service) SetType(tag, kind string) {
	p := s.plugins[tag]
	p.Type = kind
	s.plugins[tag] = p
}

func (s *Service) AddEntry(server, target string, resolve Resolve) {
	s.entries = append(s.entries, entry{Server: server, Target: target, resolve: resolve})
}

// Limit the graph to nodes reachable from actual listener entries.
func (s *Service) graph() any {
	nodes := make(map[string]Plugin)
	var visit func(string)
	visit = func(tag string) {
		if tag == "" {
			return
		}
		if _, ok := nodes[tag]; ok {
			return
		}
		p := s.plugins[tag]
		nodes[tag] = p
		for _, r := range p.Rules {
			visit(r.Target)
		}
		visit(p.Primary)
		visit(p.Secondary)
	}
	entries := make([]entry, len(s.entries))
	for i, e := range s.entries {
		e.Type = s.plugins[e.Server].Type
		entries[i] = e
		visit(e.Target)
	}
	return struct {
		Entries []entry           `json:"entries"`
		Plugins map[string]Plugin `json:"plugins"`
	}{entries, nodes}
}

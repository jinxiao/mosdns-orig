// Package status exposes a redacted view of the live DNS configuration.
package status

import (
	"context"

	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/miekg/dns"
)

type Rule struct {
	Action     string       `json:"action"`
	Target     string       `json:"target,omitempty"`
	Upstreams  []string     `json:"upstreams,omitempty"`
	Matches    []string     `json:"matches,omitempty"`
	Conditions []string     `json:"conditions,omitempty"`
	DomainSets []*DomainSet `json:"domainSets,omitempty"`
	Endpoints  []Endpoint   `json:"endpoints,omitempty"`
}

type Plugin struct {
	Type      string     `json:"type"`
	Upstreams []string   `json:"upstreams,omitempty"`
	Rules     []Rule     `json:"rules,omitempty"`
	Primary   string     `json:"primary,omitempty"`
	Secondary string     `json:"secondary,omitempty"`
	Endpoints []Endpoint `json:"endpoints,omitempty"`
	Fallback  *Fallback  `json:"fallback,omitempty"`
}

type Resolve func(context.Context, *query_context.Context) *dns.Msg

type entry struct {
	Server  string `json:"server"`
	Type    string `json:"type"`
	Target  string `json:"target"`
	resolve Resolve
}

// Service is populated during plugin initialization, before HTTP starts.
// Retain only allowlisted summaries, never raw arguments or complete URLs.
type Service struct {
	details        bool
	domainSets     map[string]*DomainSet
	endpointsByTag map[string]map[string]Endpoint
	entries        []entry
	plugins        map[string]Plugin
	slots          chan struct{}
}

func New() *Service {
	return NewWithDetails(false)
}

func NewWithDetails(details bool) *Service {
	return &Service{
		details:        details,
		domainSets:     make(map[string]*DomainSet),
		endpointsByTag: make(map[string]map[string]Endpoint),
		plugins:        make(map[string]Plugin),
		slots:          make(chan struct{}, 4),
	}
}

func (s *Service) Register(tag string, p Plugin) {
	s.plugins[tag] = p
	if len(p.Endpoints) > 0 {
		index := make(map[string]Endpoint, len(p.Endpoints))
		for _, e := range p.Endpoints {
			if e.Tag != "" {
				index[e.Tag] = e
			}
		}
		s.endpointsByTag[tag] = index
	}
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
	// Send a shared set only once, and only when referenced by a reachable rule.
	domainRules := make(map[string][]string)
	var visit func(string, bool)
	visit = func(tag string, restricted bool) {
		if tag == "" {
			return
		}
		p := s.plugins[tag]
		// Restricted calls carry only their selected endpoints on the rule.
		// A direct entry or unrestricted call also needs the full plugin list.
		if restricted {
			p.Endpoints = nil
		}
		if _, seen := nodes[tag]; seen {
			if len(p.Endpoints) > 0 {
				nodes[tag] = p
			}
			return
		}
		nodes[tag] = p
		for _, r := range p.Rules {
			for _, set := range r.DomainSets {
				if len(set.rules) > 0 {
					domainRules[set.Tag] = set.rules
				}
			}
			visit(r.Target, len(r.Upstreams) > 0)
		}
		visit(p.Primary, false)
		visit(p.Secondary, false)
	}
	entries := make([]entry, len(s.entries))
	for i, e := range s.entries {
		e.Type = s.plugins[e.Server].Type
		entries[i] = e
		visit(e.Target, false)
	}
	return struct {
		Entries     []entry             `json:"entries"`
		Plugins     map[string]Plugin   `json:"plugins"`
		Details     bool                `json:"details,omitempty"`
		DomainRules map[string][]string `json:"domainRules,omitempty"`
	}{entries, nodes, s.details, domainRules}
}

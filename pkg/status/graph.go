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
	// UpstreamStats reads one live snapshot by index in Upstreams.
	UpstreamStats func(int) UpstreamStats `json:"-"`
}

// UpstreamStats counts completed attempts, excluding cancellations.
// Failures includes timeouts. Only valid responses contribute to AvgLatencyMS.
type UpstreamStats struct {
	Health       string  `json:"health"`
	Queries      uint64  `json:"queries"`
	Failures     uint64  `json:"failures"`
	Timeouts     uint64  `json:"timeouts"`
	AvgLatencyMS float64 `json:"avgLatencyMs"`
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

type graph struct {
	Entries     []entry             `json:"entries"`
	Plugins     map[string]Plugin   `json:"plugins"`
	Details     bool                `json:"details,omitempty"`
	DomainRules map[string][]string `json:"domainRules,omitempty"`

	forward upstreamSelection
}

// Keep the union of tags selected across all reachable rules. An unrestricted
// call makes the entire group visible, regardless of traversal order.
type upstreamSelection map[string]map[string]bool

func (groups upstreamSelection) include(group string, selected []string) {
	if len(selected) == 0 {
		groups[group] = nil
		return
	}
	tags, seen := groups[group]
	if !seen {
		tags = make(map[string]bool)
		groups[group] = tags
	}
	if tags != nil {
		for _, name := range selected {
			tags[name] = true
		}
	}
}

// Limit the graph to nodes reachable from actual listener entries.
func (s *Service) graph() graph {
	nodes := make(map[string]Plugin)
	forward := make(upstreamSelection)
	// Send a shared set only once, and only when referenced by a reachable rule.
	domainRules := make(map[string][]string)
	var visit func(string, []string)
	visit = func(tag string, selected []string) {
		if tag == "" {
			return
		}
		p := s.plugins[tag]
		if p.UpstreamStats != nil {
			forward.include(tag, selected)
		}
		// Restricted calls carry only their selected endpoints on the rule.
		// A direct entry or unrestricted call also needs the full plugin list.
		if len(selected) > 0 {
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
			visit(r.Target, r.Upstreams)
		}
		visit(p.Primary, nil)
		visit(p.Secondary, nil)
	}
	entries := make([]entry, len(s.entries))
	for i, e := range s.entries {
		e.Type = s.plugins[e.Server].Type
		entries[i] = e
		visit(e.Target, nil)
	}
	return graph{entries, nodes, s.details, domainRules, forward}
}

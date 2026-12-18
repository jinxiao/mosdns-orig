package status

import (
	"net/url"
	"strings"
	"unicode"
)

type Endpoint struct {
	Tag     string `json:"tag,omitempty"`
	Address string `json:"address"`
}

type DomainSet struct {
	Tag      string   `json:"tag"`
	GeoSite  []string `json:"geosite,omitempty"`
	Explicit int      `json:"explicit"`
	rules    []string
}

type Fallback struct {
	ThresholdMS   int64 `json:"thresholdMs"`
	AlwaysStandby bool  `json:"alwaysStandby"`
}

func (s *Service) DetailsEnabled() bool { return s.details }

// Only show inline domain patterns. Keep an empty slot for redacted values
// so the order and count still agree with the configured exps.
func displayRule(exp string) string {
	kind, pattern, ok := strings.Cut(exp, ":")
	if !ok {
		kind, pattern = "domain", exp
	}
	switch kind {
	case "domain", "full", "keyword", "regexp":
	default:
		return ""
	}
	if pattern == "" || strings.Contains(pattern, `:\`) || strings.HasPrefix(pattern, `\\`) {
		return ""
	}
	for _, r := range pattern {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r) || strings.ContainsRune("._-", r) {
			continue
		}
		if kind == "regexp" && strings.ContainsRune(`\^$*+?()[]{}|,:`, r) {
			continue
		}
		return ""
	}
	return exp
}

func (s *Service) RegisterDomainSet(tag string, exps, tags []string) {
	if !s.details {
		return
	}
	set := &DomainSet{Tag: tag, Explicit: len(exps)}
	for _, exp := range exps {
		set.rules = append(set.rules, displayRule(exp))
	}
	for _, t := range tags {
		if !strings.ContainsAny(t, "/\\:?#") {
			set.GeoSite = append(set.GeoSite, t)
		}
	}
	s.domainSets[tag] = set
}

func (s *Service) DomainSet(tag string) *DomainSet { return s.domainSets[tag] }

// Rebuild from scheme and authority only. In particular never fall back to
// the input on parse failure: DoH userinfo, paths and queries may hold secrets.
func NewEndpoint(tag, addr string) Endpoint {
	e := Endpoint{Tag: tag}
	if !strings.Contains(addr, "://") {
		addr = "udp://" + addr
	}
	u, err := url.Parse(addr)
	if err != nil || u.Hostname() == "" || strings.Contains(u.Host, "%") {
		return e
	}
	switch u.Scheme {
	case "udp", "tcp", "tls", "https", "h3", "quic", "doq", "tcp+pipeline", "tls+pipeline":
		e.Address = u.Scheme + "://" + u.Host
	}
	return e
}

func (s *Service) SelectedEndpoints(plugin string, tags []string) []Endpoint {
	if !s.details || len(tags) == 0 {
		return nil
	}
	var selected []Endpoint
	for _, tag := range tags {
		if e, ok := s.endpointsByTag[plugin][tag]; ok {
			selected = append(selected, e)
		}
	}
	return selected
}

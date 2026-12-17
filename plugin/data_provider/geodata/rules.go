package geodata

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/IrineSistiana/mosdns/v5/pkg/matcher/domain"
	"go4.org/netipx"
	"google.golang.org/protobuf/encoding/protowire"
)

func attribute(b []byte) (string, error) {
	var key string
	err := fields(b, func(f field) error {
		if f.num == 1 {
			s, err := f.nonEmptyString()
			if err != nil {
				return err
			}
			key = strings.ToLower(s)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if key == "" {
		return "", errors.New("missing attribute key")
	}
	return key, nil
}

func (s *selector) matches(attrs []string) bool {
	for _, filter := range s.attrs {
		key, negative := strings.CutPrefix(filter, "!")
		if slices.Contains(attrs, key) == negative {
			return false
		}
	}
	return true
}

func LoadSites(sources []Source, m *domain.MixMatcher[struct{}]) error {
	// Domain.Type: Plain, Regex, RootDomain, Full.
	kinds := [...]string{domain.MatcherKeyword, domain.MatcherRegexp, domain.MatcherDomain, domain.MatcherFull}
	add := func(b []byte, selectors []*selector) error {
		var kind uint64
		var value string
		var attrs []string
		err := fields(b, func(f field) error {
			switch f.num {
			case 1:
				if f.typ != protowire.VarintType || f.value >= uint64(len(kinds)) {
					return errors.New("invalid domain type")
				}
				kind = f.value
			case 2:
				s, err := f.nonEmptyString()
				if err != nil {
					return err
				}
				value = s
			case 3:
				key, err := attribute(f.data)
				if err != nil {
					return err
				}
				attrs = append(attrs, key)
			}
			return nil
		})
		if err != nil {
			return err
		}
		if value == "" || (kinds[kind] != domain.MatcherRegexp && strings.Trim(value, ".") == "") {
			return errors.New("empty domain rule")
		}
		include := false
		for _, sel := range selectors {
			if sel.matches(attrs) {
				sel.matched = true
				include = true
			}
		}
		if !include {
			return nil
		}
		return m.GetSubMatcher(kinds[kind]).Add(value, struct{}{})
	}
	for _, s := range sources {
		if err := s.load(true, add); err != nil {
			return fmt.Errorf("geosite %q: %w", s.File, err)
		}
	}
	return nil
}

func LoadIPs(sources []Source) (*netipx.IPSet, error) {
	if len(sources) == 0 {
		return nil, nil
	}
	var m netipx.IPSetBuilder
	add := func(b []byte, selectors []*selector) error {
		var addr netip.Addr
		var prefix uint64
		err := fields(b, func(f field) error {
			switch f.num {
			case 1:
				ip, ok := netip.AddrFromSlice(f.data)
				if !ok {
					return errors.New("invalid IP address length")
				}
				addr = ip
			case 2:
				if f.typ != protowire.VarintType {
					return errors.New("invalid prefix encoding")
				}
				prefix = f.value
			}
			return nil
		})
		if err != nil {
			return err
		}
		if !addr.IsValid() || prefix > uint64(addr.BitLen()) {
			return fmt.Errorf("invalid CIDR %s/%d", addr, prefix)
		}
		m.AddPrefix(netip.PrefixFrom(addr, int(prefix)))
		for _, sel := range selectors {
			sel.matched = true
		}
		return nil
	}
	for _, s := range sources {
		if err := s.load(false, add); err != nil {
			return nil, fmt.Errorf("geoip %q: %w", s.File, err)
		}
	}
	return m.IPSet()
}

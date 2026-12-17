package geodata

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/IrineSistiana/mosdns/v5/pkg/matcher/domain"
	"github.com/IrineSistiana/mosdns/v5/pkg/matcher/netlist"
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

func LoadSites(sources []Source, m *domain.MixMatcher[struct{}], checkOnly bool) (*Sites, error) {
	result := &Sites{other: m}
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
		if !include || (checkOnly && kinds[kind] != domain.MatcherRegexp) {
			return nil
		}
		return m.GetSubMatcher(kinds[kind]).Add(value, struct{}{})
	}
	load := func(entry []byte, selectors []*selector) error {
		// A canonical RootDomain record has no attributes. Evaluate the
		// filters for that case once, even for large negative selections.
		var plain []*selector
		for _, sel := range selectors {
			if sel.matches(nil) {
				plain = append(plain, sel)
			}
		}
		// Small groups share the general matcher to avoid probing many
		// separate tables on each DNS query.
		fast := len(entry) >= 4096
		validGroup := fast && checkOnly && utf8.Valid(entry)
		seenPlain := false
		var table suffixTable
		err := readRules(entry, true, func(b []byte, offset int) error {
			if fast {
				if name := rootName(b, validGroup); name != nil {
					seenPlain = true
					if !checkOnly && len(plain) > 0 {
						table.insert(entry, name, offset+3)
					}
					return nil
				}
			}
			return add(b, selectors)
		})
		if seenPlain {
			for _, sel := range plain {
				sel.matched = true
			}
		}
		if table.buckets != nil {
			result.suffixes = append(result.suffixes, table)
		}
		return err
	}
	for _, s := range sources {
		if err := s.load(true, load); err != nil {
			return nil, fmt.Errorf("geosite %q: %w", s.File, err)
		}
	}
	return result, nil
}

func LoadIPs(sources []Source, checkOnly bool) (*netlist.List, error) {
	if len(sources) == 0 {
		return nil, nil
	}
	m := netlist.NewNativeList()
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
		if !checkOnly {
			m.Append(netip.PrefixFrom(addr, int(prefix)))
		}
		for _, sel := range selectors {
			sel.matched = true
		}
		return nil
	}
	for _, s := range sources {
		if err := s.load(false, func(entry []byte, selectors []*selector) error {
			return readRules(entry, false, func(b []byte, _ int) error { return add(b, selectors) })
		}); err != nil {
			return nil, fmt.Errorf("geoip %q: %w", s.File, err)
		}
	}
	m.Sort()
	return m, nil
}

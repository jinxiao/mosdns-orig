package geodata

import (
	"bytes"
	"hash/maphash"
	"strings"
	"unicode/utf8"

	"github.com/IrineSistiana/mosdns/v5/pkg/matcher/domain"
)

// suffixTable stores offsets into the immutable protobuf group. Zero
// denotes an empty bucket. Always compare the full name on collisions.
type suffixTable struct {
	data    []byte
	seed    maphash.Seed
	buckets []uint32
}

func (t *suffixTable) insert(entry, name []byte, offset int) {
	if t.buckets == nil {
		t.data = entry
		t.seed = maphash.MakeSeed()
		// A canonical rule needs at least 7 bytes including its tag
		// and length. Reserve at least one empty bucket for terminating misses.
		t.buckets = make([]uint32, len(entry)/6+1)
	}
	i := t.index(maphash.Bytes(t.seed, name))
	for t.buckets[i] != 0 {
		if bytes.Equal(t.name(t.buckets[i]), name) {
			return
		}
		i = t.next(i)
	}
	t.buckets[i] = uint32(offset)
}

// Scale a uniform 32-bit hash to the bucket count without rounding
// the allocation up to a power of two.
func (t *suffixTable) index(h uint64) int {
	return int(uint64(uint32(h)) * uint64(len(t.buckets)) >> 32)
}

func (t *suffixTable) next(i int) int {
	if i+1 == len(t.buckets) {
		return 0
	}
	return i + 1
}

func (t *suffixTable) name(offset uint32) []byte {
	off := int(offset)
	n := int(t.data[off])
	return t.data[off+1 : off+1+n]
}

func (t *suffixTable) contains(name string) bool {
	for i := t.index(maphash.String(t.seed, name)); t.buckets[i] != 0; i = t.next(i) {
		if string(t.name(t.buckets[i])) == name {
			return true
		}
	}
	return false
}

// Most rules are two labels long. Probe that suffix first, then
// check all remaining suffixes. The result is boolean, order is irrelevant.
func (t *suffixTable) match(name string) bool {
	if name == "" {
		return false
	}
	dot := strings.LastIndexByte(name, '.')
	if dot < 0 {
		return t.contains(name)
	}
	start := strings.LastIndexByte(name[:dot], '.') + 1
	for {
		if t.contains(name[start:]) {
			return true
		}
		if start == 0 {
			break
		}
		start = strings.LastIndexByte(name[:start-1], '.') + 1
	}
	return t.contains(name[dot+1:])
}

type Sites struct {
	suffixes []suffixTable
	other    *domain.MixMatcher[struct{}]
}

func (s *Sites) Match(name string) (struct{}, bool) {
	name = domain.NormalizeDomain(name)
	suffix := domain.TrimDot(name)
	for i := range s.suffixes {
		if s.suffixes[i].match(suffix) {
			return struct{}{}, true
		}
	}
	return s.other.MatchNormalized(name)
}

// Fast path for a canonical attribute-free Domain{type: RootDomain, value: ...}.
// All other encodings and names go through the normal parser and matcher.
func rootName(rule []byte, validGroup bool) []byte {
	if len(rule) < 5 || rule[0] != 8 || rule[1] != 2 || rule[2] != 0x12 || rule[3] >= 128 || int(rule[3]) != len(rule)-4 {
		return nil
	}
	name := rule[4:]
	if name[0] == '.' || name[len(name)-1] == '.' {
		return nil
	}
	// The preceding one-byte length and an ASCII last byte ensure both
	// boundaries are rune boundaries when the complete group is valid UTF-8.
	if validGroup && name[len(name)-1] < utf8.RuneSelf {
		return name
	}
	for _, c := range name {
		if c >= 128 || c >= 'A' && c <= 'Z' {
			return nil
		}
	}
	return name
}

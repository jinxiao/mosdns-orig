package geodata

import (
	"hash/maphash"
	"math/bits"
	"strings"
	"unicode/utf8"

	"github.com/IrineSistiana/mosdns/v5/pkg/matcher/domain"
)

// suffixTable indexes canonical RootDomain records directly in an immutable
// group. Each bucket links offsets into the original protobuf. Always compare
// the full name on lookup, including when hashes collide.
type suffixTable struct {
	data    []byte
	seed    maphash.Seed
	buckets []uint32
	records []record
}

type record struct {
	offset uint32
	next   uint32
}

func (t *suffixTable) insert(entry, name []byte, offset int) {
	if t.buckets == nil {
		t.data = entry
		t.seed = maphash.MakeSeed()
		// Use the encoded size as a hint. A typical rule takes 16-20 bytes.
		count := len(entry) / 16
		t.buckets = make([]uint32, 1<<bits.Len(uint(count)))
		t.records = make([]record, 1, count+1)
	}
	i := int(maphash.Bytes(t.seed, name)) & (len(t.buckets) - 1)
	t.records = append(t.records, record{uint32(offset), t.buckets[i]})
	t.buckets[i] = uint32(len(t.records) - 1)
}

func (t *suffixTable) contains(name string) bool {
	i := int(maphash.String(t.seed, name)) & (len(t.buckets) - 1)
	for j := t.buckets[i]; j != 0; j = t.records[j].next {
		off := int(t.records[j].offset)
		n := int(t.data[off])
		if n == len(name) && string(t.data[off+1:off+1+n]) == name {
			return true
		}
	}
	return false
}

type Sites struct {
	suffixes []suffixTable
	other    *domain.MixMatcher[struct{}]
}

func (s *Sites) Match(name string) (struct{}, bool) {
	if len(s.suffixes) > 0 {
		suffix := domain.TrimDot(domain.NormalizeDomain(name))
		for suffix != "" {
			for i := range s.suffixes {
				if s.suffixes[i].contains(suffix) {
					return struct{}{}, true
				}
			}
			_, suffix, _ = strings.Cut(suffix, ".")
		}
	}
	return s.other.Match(name)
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

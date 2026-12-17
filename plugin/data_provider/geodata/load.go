// Package geodata reads local V2Ray GeoSiteList and GeoIPList protobuf files.
// Schema: https://github.com/v2fly/v2ray-core/blob/master/app/router/routercommon/common.proto
package geodata

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"unicode/utf8"

	"google.golang.org/protobuf/encoding/protowire"
)

type Source struct {
	File string   `yaml:"file"`
	Tags []string `yaml:"tags"`
}

func Files(text []string, sources []Source) []string {
	files := slices.Clone(text)
	for _, source := range sources {
		files = append(files, source.File)
	}
	return files
}

type selector struct {
	tag     string
	attrs   []string
	matched bool
}

func (s Source) selectors(site bool) (map[string][]*selector, error) {
	if s.File == "" || len(s.Tags) == 0 {
		return nil, errors.New("file and tags are required")
	}
	groups := make(map[string][]*selector)
	for _, tag := range s.Tags {
		parts := strings.Split(strings.ToLower(tag), "@")
		if parts[0] == "" || strings.ContainsAny(tag, " \t\n\r") {
			return nil, fmt.Errorf("invalid tag %q", tag)
		}
		if !site && len(parts) > 1 {
			return nil, fmt.Errorf("GeoIP tag %q cannot filter attributes", tag)
		}
		for _, attr := range parts[1:] {
			if attr == "" || attr == "!" || strings.HasPrefix(attr, "!!") {
				return nil, fmt.Errorf("invalid attribute in tag %q", tag)
			}
		}
		groups[parts[0]] = append(groups[parts[0]], &selector{tag: tag, attrs: parts[1:]})
	}
	return groups, nil
}

// Most writers put country_code first. Read only a small window for
// unselected groups. If fields are reordered, read the group to find its code.
func readGroups(path string, groups map[string][]*selector, visit addGroup) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	var buf [4096]byte
	var window []byte
	for off, index := int64(0), 0; off < info.Size(); index++ {
		// Keep enough bytes for the tag, length and a typical country code.
		if len(window) < 128 {
			n, err := f.ReadAt(buf[:min(int64(len(buf)), info.Size()-off)], off)
			if err != nil {
				return fmt.Errorf("reading entry #%d: %w", index, err)
			}
			window = buf[:n]
		}
		key, n := protowire.ConsumeVarint(window)
		if n < 0 || key != protowire.EncodeTag(1, protowire.BytesType) {
			return fmt.Errorf("invalid list entry #%d", index)
		}
		size, k := protowire.ConsumeVarint(window[n:])
		if k < 0 || size > 1<<31-1 {
			return fmt.Errorf("invalid length of entry #%d", index)
		}
		start := off + int64(n+k)
		if int64(size) > info.Size()-start {
			return fmt.Errorf("reading entry #%d: %w", index, io.ErrUnexpectedEOF)
		}
		off = start + int64(size)
		window = window[n+k:]
		head := window[:min(int(size), len(window))]
		window = window[len(head):]
		code := leadingCode(head)
		if code != "" && len(groups[code]) == 0 {
			continue
		}

		entry := make([]byte, int(size))
		copy(entry, head)
		if len(head) < len(entry) {
			if _, err := f.ReadAt(entry[len(head):], start+int64(len(head))); err != nil {
				return fmt.Errorf("reading entry #%d: %w", index, err)
			}
		}
		if code == "" {
			err := fields(entry, func(f field) error {
				if f.num == 1 {
					name, err := f.nonEmptyString()
					if err != nil {
						return err
					}
					code = strings.ToLower(name)
				}
				return nil
			})
			if err != nil {
				return fmt.Errorf("entry #%d: %w", index, err)
			}
			if code == "" {
				return fmt.Errorf("entry #%d: missing country_code", index)
			}
		}
		if selected := groups[code]; len(selected) > 0 {
			if err := visit(entry, selected); err != nil {
				return fmt.Errorf("group %q: %w", code, err)
			}
		}
	}
	return nil
}

func leadingCode(head []byte) string {
	if len(head) > 0 && head[0] == 0x0a {
		code, n := protowire.ConsumeBytes(head[1:])
		if n > 0 && len(code) > 0 && utf8.Valid(code) {
			return strings.ToLower(string(code))
		}
	}
	return ""
}

type field struct {
	num   protowire.Number
	typ   protowire.Type
	data  []byte
	value uint64
}

// Decode the two wire types used by the schema and skip unknown extensions.
func fields(b []byte, visit func(field) error) error {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return protowire.ParseError(n)
		}
		b = b[n:]
		f := field{num: num, typ: typ}
		switch typ {
		case protowire.BytesType:
			f.data, n = protowire.ConsumeBytes(b)
		case protowire.VarintType:
			f.value, n = protowire.ConsumeVarint(b)
		default:
			n = protowire.ConsumeFieldValue(num, typ, b)
		}
		if n < 0 {
			return protowire.ParseError(n)
		}
		if err := visit(f); err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

func (f field) nonEmptyString() (string, error) {
	if len(f.data) == 0 || !utf8.Valid(f.data) {
		return "", fmt.Errorf("invalid string in field %d", f.num)
	}
	return string(f.data), nil
}

type addGroup func([]byte, []*selector) error

func (s Source) load(site bool, add addGroup) error {
	groups, err := s.selectors(site)
	if err != nil {
		return err
	}
	err = readGroups(s.File, groups, add)
	if err != nil {
		return err
	}
	for _, selectors := range groups {
		for _, sel := range selectors {
			if !sel.matched {
				return fmt.Errorf("tag %q not found or matched no rules", sel.tag)
			}
		}
	}
	return nil
}

// readRules validates group metadata and passes each rule's offset to the
// index. Only the common one-byte tag and length bypass the varint decoder.
func readRules(entry []byte, site bool, add func([]byte, int) error) error {
	for pos, index := 0, 0; pos < len(entry); {
		var size int
		if len(entry)-pos >= 2 && entry[pos] == 0x12 && entry[pos+1] < 128 {
			size = int(entry[pos+1])
			pos += 2
			if size > len(entry)-pos {
				return io.ErrUnexpectedEOF
			}
		} else {
			num, typ, n := protowire.ConsumeTag(entry[pos:])
			if n < 0 {
				return protowire.ParseError(n)
			}
			pos += n
			if num != 2 {
				k := protowire.ConsumeFieldValue(num, typ, entry[pos:])
				if k < 0 {
					return protowire.ParseError(k)
				}
				if !site && num == 3 {
					if typ != protowire.VarintType {
						return errors.New("invalid inverse_match")
					}
					inverse, _ := protowire.ConsumeVarint(entry[pos:])
					if inverse != 0 {
						return errors.New("unsupported inverse_match")
					}
				}
				pos += k
				continue
			}
			if typ != protowire.BytesType {
				return errors.New("invalid rule encoding")
			}
			rule, k := protowire.ConsumeBytes(entry[pos:])
			if k < 0 {
				return protowire.ParseError(k)
			}
			size = len(rule)
			pos += k - size
		}
		if err := add(entry[pos:pos+size], pos); err != nil {
			return fmt.Errorf("rule #%d: %w", index, err)
		}
		pos += size
		index++
	}
	return nil
}

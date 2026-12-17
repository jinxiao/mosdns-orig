// Package geodata reads local V2Ray GeoSiteList and GeoIPList protobuf files.
// Schema: https://github.com/v2fly/v2ray-core/blob/master/app/router/routercommon/common.proto
package geodata

import (
	"bufio"
	"bytes"
	"encoding/binary"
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

// Both lists use repeated length-delimited entry = 1. Reuse the buffer for
// each entry so the raw file and unselected rule objects are never retained.
func readGroups(path string, visit func([]byte) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	r := bufio.NewReader(f)
	var buf bytes.Buffer
	for i := 0; ; i++ {
		key, err := binary.ReadUvarint(r)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("entry #%d: %w", i, err)
		}
		if key != protowire.EncodeTag(1, protowire.BytesType) {
			return fmt.Errorf("invalid list entry #%d", i)
		}
		size, err := binary.ReadUvarint(r)
		if err != nil || size > 1<<31-1 {
			return fmt.Errorf("invalid length of entry #%d", i)
		}
		buf.Reset()
		// Grow only with bytes actually read, even for a corrupt length.
		if _, err := io.CopyN(&buf, r, int64(size)); err != nil {
			return fmt.Errorf("reading entry #%d: %w", i, err)
		}
		if err := visit(buf.Bytes()); err != nil {
			return fmt.Errorf("entry #%d: %w", i, err)
		}
	}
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

type addRule func([]byte, []*selector) error

func (s Source) load(site bool, add addRule) error {
	groups, err := s.selectors(site)
	if err != nil {
		return err
	}
	err = readGroups(s.File, func(entry []byte) error {
		// Protobuf fields may arrive in any order. Resolve country_code
		// and inverse_match before decoding any rules.
		var code string
		var inverse bool
		err := fields(entry, func(f field) error {
			switch f.num {
			case 1:
				name, err := f.nonEmptyString()
				if err != nil {
					return err
				}
				code = strings.ToLower(name)
			case 2:
				if f.typ != protowire.BytesType {
					return errors.New("invalid rule encoding")
				}
			case 3:
				if !site {
					if f.typ != protowire.VarintType {
						return errors.New("invalid inverse_match")
					}
					inverse = f.value != 0
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		if code == "" {
			return errors.New("missing country_code")
		}
		selectors := groups[code]
		if len(selectors) == 0 {
			return nil
		}
		if inverse {
			return fmt.Errorf("GeoIP group %q uses unsupported inverse_match", code)
		}
		index := 0
		return fields(entry, func(f field) error {
			if f.num != 2 {
				return nil
			}
			if err := add(f.data, selectors); err != nil {
				return fmt.Errorf("group %q rule #%d: %w", code, index, err)
			}
			index++
			return nil
		})
	})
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

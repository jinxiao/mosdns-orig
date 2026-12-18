package nftset

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseArgs(t *testing.T) {
	for _, input := range []string{
		"",
		"invalid,table,set,ipv6_addr,48",
		",table,set,ipv4_addr,24",
		"ip,,set,ipv4_addr,24",
		"ip6,table,,ipv6_addr,48",
		"inet,table,set,ipv4_addr,33",
		"inet,table,set,ipv6_addr,129",
		"inet,table,set,ipv4_addr,-1",
		"inet,table,set,ipv6_addr,-1",
	} {
		t.Run(input, func(t *testing.T) {
			_, err := ParseArgs(input)
			require.Error(t, err)
		})
	}
}

func TestParseValidArgs(t *testing.T) {
	for _, input := range []string{
		"ip,table,set,ipv4_addr,32",
		"ip6,table,set,ipv6_addr,128",
		"inet,table,v4,ipv4_addr,0 inet,table,v6,ipv6_addr,0",
	} {
		_, err := ParseArgs(input)
		require.NoError(t, err, "input %q", input)
	}
}

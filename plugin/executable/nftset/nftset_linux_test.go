package nftset

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInvalidIPv6OnlySetup(t *testing.T) {
	_, err := newNftSetPlugin(&Args{
		IPv6: SetArgs{TableFamily: "invalid", Table: "table", Set: "set", Mask: 64},
	})
	require.ErrorContains(t, err, "invalid")
}

func TestZeroMaskDefaults(t *testing.T) {
	a, err := ParseArgs("inet,table,v4,ipv4_addr,0 inet,table,v6,ipv6_addr,0")
	require.NoError(t, err)
	p, err := newNftSetPlugin(a)
	require.NoError(t, err)
	defer p.Close()
	require.Equal(t, 24, p.args.IPv4.Mask)
	require.Equal(t, 48, p.args.IPv6.Mask)
}

package tcp_server

import (
	"testing"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/stretchr/testify/require"
)

func TestStartServerDefaults(t *testing.T) {
	// Stop at entry lookup so this test never binds a privileged port.
	bp := coremain.NewBP("test", coremain.NewTestMosdnsWithPlugins(nil))
	args := &Args{Entry: "missing"}
	_, err := StartServer(bp, args)
	require.ErrorContains(t, err, "missing")
	require.Equal(t, "127.0.0.1:53", args.Listen)
	require.Equal(t, 10, args.IdleTimeout)
}

package upstream

import (
	"crypto/tls"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCheckAddressBootstrapVersion(t *testing.T) {
	const addr = "https://resolver.test/dns-query"
	for _, version := range []int{-1, 0, 4, 5, 6} {
		opt := Opt{Bootstrap: "127.0.0.1", BootstrapVer: version}
		checkErr := CheckAddress(addr, opt)
		u, err := NewUpstream(addr, opt)
		if u != nil {
			u.Close()
		}
		switch version {
		case 0, 4, 6:
			require.NoError(t, err)
			require.NoError(t, checkErr)
		default:
			require.Error(t, err)
			if checkErr == nil {
				t.Errorf("CheckAddress accepted bootstrap_version %d, NewUpstream returned %v", version, err)
			}
		}
	}

	// A disabled or bypassed bootstrap must remain compatible with startup.
	for _, opt := range []Opt{
		{BootstrapVer: 5},
		{BootstrapVer: 5, Bootstrap: "127.0.0.1", DialAddr: "192.0.2.1"},
		{BootstrapVer: 5, Bootstrap: "127.0.0.1", Socks5: "127.0.0.1:1080"},
	} {
		require.NoError(t, CheckAddress(addr, opt))
		u, err := NewUpstream(addr, opt)
		require.NoError(t, err)
		require.NoError(t, u.Close())
	}
	// SOCKS5 does not proxy the UDP transports.
	for _, scheme := range []string{"h3", "doq", "quic"} {
		opt := Opt{BootstrapVer: 5, Bootstrap: "127.0.0.1", Socks5: "127.0.0.1:1080"}
		require.Error(t, CheckAddress(scheme+"://resolver.test", opt))
	}
}

type connectionCounts struct {
	opened, closed atomic.Int32
}

func (c *connectionCounts) OnEvent(event Event) {
	switch event {
	case EventConnOpen:
		c.opened.Add(1)
	case EventConnClose:
		c.closed.Add(1)
	}
}

func TestDoTConnectionEvents(t *testing.T) {
	addr, shutdown := newDoTTestServer(t, new(vServer))
	defer shutdown()

	for _, scheme := range []string{"tls", "tls+pipeline"} {
		t.Run(scheme, func(t *testing.T) {
			counts := new(connectionCounts)
			u, err := NewUpstream(scheme+"://"+addr, Opt{
				TLSConfig:     &tls.Config{InsecureSkipVerify: true},
				EventObserver: counts,
			})
			require.NoError(t, err)
			defer u.Close()
			testExchange(t, u)
			testExchange(t, u)
			require.Zero(t, counts.closed.Load())
			require.NoError(t, u.Close())
			if open, closed := counts.opened.Load(), counts.closed.Load(); open != 1 || closed != 1 {
				t.Errorf("one reused connection produced %d opens and %d closes", open, closed)
			}
		})
	}
}

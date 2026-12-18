package quic_server

import (
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/pkg/utils"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence"
	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/require"
)

func serverConfig(t *testing.T) (*coremain.BP, *Args) {
	t.Helper()
	m := coremain.NewTestMosdnsWithPlugins(map[string]any{"test": new(sequence.Sequence)})
	dir := t.TempDir()
	a := &Args{Entry: "test", Listen: "127.0.0.1:0", Cert: filepath.Join(dir, "cert.pem"), Key: filepath.Join(dir, "key.pem")}
	cert, err := utils.GenerateCertificate("resolver.test")
	require.NoError(t, err)
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(a.Cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0600))
	require.NoError(t, os.WriteFile(a.Key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600))
	return coremain.NewBP("quic", m), a
}

func TestCloseReleasesUDPSocket(t *testing.T) {
	bp, args := serverConfig(t)
	s, err := StartServer(bp, args)
	require.NoError(t, err)
	addr := s.l.Addr().String()
	require.NoError(t, s.Close())
	require.NoError(t, s.Close())

	c, err := net.ListenPacket("udp", addr)
	require.NoError(t, err)
	c.Close()
}

func TestListenFailureReleasesUDPSocket(t *testing.T) {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer c.Close()
	addr := c.LocalAddr().String()
	// A nil TLS config fails after the UDP socket is created.
	_, err = listenQUIC(&quic.Transport{Conn: c}, nil, nil)
	require.Error(t, err)

	rebound, err := net.ListenPacket("udp", addr)
	require.NoError(t, err)
	rebound.Close()
}

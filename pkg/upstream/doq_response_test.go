package upstream

import (
	"context"
	"crypto/tls"
	"testing"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/dnsutils"
	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
	"github.com/IrineSistiana/mosdns/v5/pkg/upstream/transport"
	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/require"
)

func TestDoQWireID(t *testing.T) {
	cert, client := testTLSConfig(t)
	client.NextProtos = []string{"doq"}
	client.ServerName = "resolver.test"
	l, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: client.NextProtos}, nil)
	require.NoError(t, err)
	defer l.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, l.Addr().String(), client, nil)
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")
	peer, err := l.Accept(ctx)
	require.NoError(t, err)
	q := new(dns.Msg).SetQuestion("example.test.", dns.TypeA)
	q.Id = 123
	wire, err := q.Pack()
	require.NoError(t, err)
	for _, id := range []uint16{123, 0} {
		x, _ := transport.NewQuicDnsConn(conn).ReserveNewQuery()
		require.NotNil(t, x)
		done := make(chan error, 1)
		go func() {
			r, err := x.ExchangeReserved(ctx, wire)
			if r != nil {
				pool.ReleaseBuf(r)
			}
			done <- err
		}()
		stream, err := peer.AcceptStream(ctx)
		require.NoError(t, err)
		deadline, _ := ctx.Deadline()
		require.NoError(t, stream.SetDeadline(deadline))
		req, _, err := dnsutils.ReadMsgFromTCP(stream)
		require.NoError(t, err)
		require.Zero(t, req.Id)
		r := new(dns.Msg).SetReply(req)
		r.Id = id
		_, err = dnsutils.WriteMsgToTCP(stream, r)
		require.NoError(t, err)
		require.NoError(t, stream.Close())
		err = <-done
		if id == 0 {
			require.NoError(t, err)
		} else {
			require.Error(t, err)
		}
	}
}

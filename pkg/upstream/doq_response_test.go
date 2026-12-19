package upstream

import (
	"context"
	"crypto/tls"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/dnsutils"
	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
	"github.com/IrineSistiana/mosdns/v5/pkg/upstream/transport"
	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/require"
)

func doqTestPeer(t *testing.T) (context.Context, *quic.Conn, *quic.Conn) {
	t.Helper()
	cert, client := testTLSConfig(t)
	client.NextProtos = []string{"doq"}
	client.ServerName = "resolver.test"
	l, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: client.NextProtos}, nil)
	require.NoError(t, err)
	t.Cleanup(func() { l.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	t.Cleanup(cancel)
	conn, err := quic.DialAddr(ctx, l.Addr().String(), client, nil)
	require.NoError(t, err)
	t.Cleanup(func() { conn.CloseWithError(0, "") })
	peer, err := l.Accept(ctx)
	require.NoError(t, err)
	return ctx, conn, peer
}

func TestDoQWireID(t *testing.T) {
	ctx, conn, peer := doqTestPeer(t)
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

func TestDoQWrongIDFallsBack(t *testing.T) {
	ctx, conn, peer := doqTestPeer(t)
	first := transport.NewPipelineTransport(transport.PipelineOpts{
		DialContext: func(context.Context) (transport.DnsConn, error) { return transport.NewQuicDnsConn(conn), nil },
	})
	defer first.Close()
	q := new(dns.Msg).SetQuestion("example.test.", dns.TypeA)
	wire, err := q.Pack()
	require.NoError(t, err)
	fallback := false
	second := &testTarget{exchange: func(context.Context) (*[]byte, error) {
		fallback = true
		return pool.PackBuffer(new(dns.Msg).SetReply(q))
	}}
	m := &multiUpstream{targets: []Upstream{first, second}}
	// Warm the pipeline, then send a bad ID. A third stream would succeed,
	// masking the protocol error if the pipeline retries on the same address.
	var streams atomic.Int32
	go func() {
		for {
			stream, err := peer.AcceptStream(ctx)
			if err != nil {
				return
			}
			req, _, err := dnsutils.ReadMsgFromTCP(stream)
			if err != nil {
				return
			}
			r := new(dns.Msg).SetReply(req)
			if streams.Add(1) == 2 {
				r.Id = 1
			}
			if _, err := dnsutils.WriteMsgToTCP(stream, r); err != nil {
				return
			}
			stream.Close()
		}
	}()
	for _, u := range []Upstream{first, m} {
		resp, err := u.ExchangeContext(ctx, wire)
		require.NoError(t, err)
		pool.ReleaseBuf(resp)
	}
	require.EqualValues(t, 2, streams.Load())
	require.True(t, fallback)
}

func TestDoQCancelRead(t *testing.T) {
	ctx, conn, peer := doqTestPeer(t)
	x, _ := transport.NewQuicDnsConn(conn).ReserveNewQuery()
	require.NotNil(t, x)
	wire, err := new(dns.Msg).SetQuestion("example.test.", dns.TypeA).Pack()
	require.NoError(t, err)
	request, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		r, err := x.ExchangeReserved(request, wire)
		if r != nil {
			pool.ReleaseBuf(r)
		}
		done <- err
	}()
	stream, err := peer.AcceptStream(ctx)
	require.NoError(t, err)
	deadline, _ := ctx.Deadline()
	require.NoError(t, stream.SetDeadline(deadline))
	_, _, err = dnsutils.ReadMsgFromTCP(stream)
	require.NoError(t, err)
	cancel()
	require.ErrorIs(t, <-done, context.Canceled)
	select {
	case <-stream.Context().Done():
		require.NoError(t, conn.Context().Err(), "cancel only the request stream")
	case <-ctx.Done():
		t.Fatal("peer did not receive stream cancellation")
	}
}

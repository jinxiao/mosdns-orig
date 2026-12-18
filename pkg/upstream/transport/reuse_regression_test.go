package transport

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// Keep the read loop blocked on a pipe until the test sends a response or
// closes the connection. The write hook runs synchronously in ExchangeContext.
type reuseTestConn struct {
	net.Conn
	write func([]byte) (int, error)
}

func (c reuseTestConn) Write(b []byte) (int, error) { return c.write(b) }

func reuseTestQuery(t testing.TB) []byte {
	q := new(dns.Msg).SetQuestion("example.test.", dns.TypeA)
	q.Id = 0x1234
	wire, err := q.Pack()
	require.NoError(t, err)
	return wire
}

func TestReuseRetry(t *testing.T) {
	for _, tc := range []struct {
		name       string
		wantWrites int
		wantErr    error
	}{
		{"already canceled", 0, context.Canceled},
		{"cancel after write", 1, context.Canceled},
		{"deadline while waiting", 1, context.DeadlineExceeded},
		{"two retries", 3, io.ErrClosedPipe},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				rt := NewReuseConnTransport(ReuseConnOpts{})
				defer rt.Close()
				writes := 0
				write := func(b []byte) (int, error) {
					writes++
					switch tc.name {
					case "cancel after write":
						cancel()
					case "two retries":
						return 0, io.ErrClosedPipe
					}
					return len(b), nil
				}
				for range 4 {
					conn, peer := net.Pipe()
					defer peer.Close()
					rt.setIdle(rt.newReusableConn(reuseTestConn{conn, write}))
				}
				if tc.name == "already canceled" {
					cancel()
				}
				_, err := rt.ExchangeContext(ctx, reuseTestQuery(t))
				require.ErrorIs(t, err, tc.wantErr)
				require.Equal(t, tc.wantWrites, writes)
			})
		})
	}
}

func requireReuseCounts(t *testing.T, rt *ReuseConnTransport, total, idle int) {
	t.Helper()
	rt.m.Lock()
	conns, idleConns := len(rt.conns), len(rt.idleConns)
	rt.m.Unlock()
	require.Equal(t, total, conns, "open connections")
	require.Equal(t, idle, idleConns, "idle connections")
}

func TestReuseLateDialExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, peer := net.Pipe()
		defer peer.Close()
		started, finish := make(chan struct{}), make(chan struct{})
		rt := NewReuseConnTransport(ReuseConnOpts{
			IdleTimeout: time.Second,
			DialContext: func(context.Context) (NetConn, error) {
				close(started)
				<-finish
				return conn, nil
			},
		})
		defer rt.Close()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go func() {
			<-started
			cancel()
		}()
		_, err := rt.ExchangeContext(ctx, reuseTestQuery(t))
		require.ErrorIs(t, err, context.Canceled)
		close(finish)
		synctest.Wait()
		requireReuseCounts(t, rt, 1, 1)
		time.Sleep(rt.idleTimeout + time.Millisecond)
		synctest.Wait()
		requireReuseCounts(t, rt, 0, 0)
		require.Error(t, peer.SetDeadline(time.Now()), "late connection is still open")
	})
}

type reuseCloseProbe struct {
	net.Conn
	rt     *ReuseConnTransport
	locked bool
}

func (c *reuseCloseProbe) Close() error {
	// closeWithErr takes the transport mutex inside closeOnce.Do. Waiting
	// for closeOnce with this mutex held would invert the lock order.
	if c.rt.m.TryLock() {
		c.rt.m.Unlock()
	} else {
		c.locked = true
	}
	return c.Conn.Close()
}

func TestReuseCloseLockOrder(t *testing.T) {
	rt := NewReuseConnTransport(ReuseConnOpts{})
	conn, peer := net.Pipe()
	defer peer.Close()
	c := &reuseCloseProbe{Conn: conn, rt: rt}
	rt.newReusableConn(c)
	require.NoError(t, rt.Close())
	require.False(t, c.locked, "transport mutex held during connection close")
}

func reuseReplyTransport(t testing.TB, q []byte, id uint16) *ReuseConnTransport {
	conn, peer := net.Pipe()
	t.Cleanup(func() { peer.Close() })
	reply := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(reply, uint16(len(q)))
	copy(reply[2:], q)
	binary.BigEndian.PutUint16(reply[2:], id)
	reply[4] |= 0x80 // QR
	rt := NewReuseConnTransport(ReuseConnOpts{
		DialContext: func(context.Context) (NetConn, error) {
			return reuseTestConn{conn, func([]byte) (int, error) {
				return peer.Write(reply)
			}}, nil
		},
	})
	t.Cleanup(func() { rt.Close() })
	return rt
}

func TestReuseWrongID(t *testing.T) {
	query := reuseTestQuery(t)
	rt := reuseReplyTransport(t, query, 0x5678)
	// First use the matching ID so the next request tests a reused connection.
	warmup := reuseTestQuery(t)
	binary.BigEndian.PutUint16(warmup, 0x5678)
	valid, err := rt.ExchangeContext(t.Context(), warmup)
	require.NoError(t, err)
	pool.ReleaseBuf(valid)
	resp, err := rt.ExchangeContext(t.Context(), query)
	if resp != nil {
		defer pool.ReleaseBuf(resp)
		t.Fatalf("query ID %#x received response ID %#x", binary.BigEndian.Uint16(query), binary.BigEndian.Uint16(*resp))
	}
	require.ErrorIs(t, err, dns.ErrId)
	requireReuseCounts(t, rt, 0, 0)
}

func TestReuseReplyBeforeWriteFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, peer := net.Pipe()
		defer peer.Close()
		var rt *ReuseConnTransport
		rt = NewReuseConnTransport(ReuseConnOpts{
			DialContext: func(context.Context) (NetConn, error) {
				return reuseTestConn{conn, func(frame []byte) (int, error) {
					reply := append([]byte(nil), frame...)
					reply[4] |= 0x80
					_, err := peer.Write(reply)
					require.NoError(t, err)
					// The reader has a complete reply but no receiver yet.
					synctest.Wait()
					requireReuseCounts(t, rt, 1, 0) // Write is still in progress.
					return len(frame), io.ErrClosedPipe
				}}, nil
			},
		})
		defer rt.Close()
		resp, err := rt.ExchangeContext(t.Context(), reuseTestQuery(t))
		require.ErrorIs(t, err, io.ErrClosedPipe)
		require.Nil(t, resp)
		synctest.Wait()
		requireReuseCounts(t, rt, 0, 0)
	})
}

func TestReuseBlockedWriteDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, peer := net.Pipe()
		defer peer.Close() // Leave the peer unread so Write blocks.
		rt := NewReuseConnTransport(ReuseConnOpts{
			DialContext: func(context.Context) (NetConn, error) { return conn, nil },
		})
		defer rt.Close()
		const timeout = 200 * time.Millisecond
		ctx, cancel := context.WithTimeout(t.Context(), timeout)
		defer cancel()
		start := time.Now()
		_, err := rt.ExchangeContext(ctx, reuseTestQuery(t))
		require.Equal(t, timeout, time.Since(start))
		require.ErrorIs(t, err, context.DeadlineExceeded)
	})
}

func BenchmarkReuseExchange(b *testing.B) {
	q := reuseTestQuery(b)
	rt := reuseReplyTransport(b, q, binary.BigEndian.Uint16(q))
	b.ReportAllocs()
	for b.Loop() {
		resp, err := rt.ExchangeContext(b.Context(), q)
		if err != nil {
			b.Fatal(err)
		}
		pool.ReleaseBuf(resp)
	}
}

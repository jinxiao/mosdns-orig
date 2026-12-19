package transport

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
	"github.com/stretchr/testify/require"
)

func TestPipelineTimeoutDrainsConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := reuseTestQuery(t)
		var old *TraditionalDnsConn
		conn, peer := net.Pipe()
		defer peer.Close()
		sent := make(chan []byte, 3)
		pt := NewPipelineTransport(PipelineOpts{DialContext: func(context.Context) (DnsConn, error) {
			if old == nil {
				old = NewDnsConn(TraditionalDnsConnOpts{}, reuseTestConn{conn, func(b []byte) (int, error) {
					sent <- bytes.Clone(b)
					return len(b), nil
				}})
				return old, nil
			}
			// Only a fresh socket can get an immediate reply.
			next, echo := net.Pipe()
			t.Cleanup(func() { echo.Close() })
			return NewDnsConn(TraditionalDnsConnOpts{}, reuseTestConn{next, echo.Write}), nil
		}})
		defer pt.Close()

		done := make(chan error, 1)
		go func() {
			r, err := pt.ExchangeContext(t.Context(), q)
			if r != nil {
				pool.ReleaseBuf(r)
			}
			done <- err
		}()
		first := <-sent
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		_, err := pt.ExchangeContext(ctx, q)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Len(t, sent, 1)
		require.False(t, old.IsClosed(), "first request still waiting")

		fresh, stop := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer stop()
		r, err := pt.ExchangeContext(fresh, q)
		require.NoError(t, err)
		pool.ReleaseBuf(r)
		_, err = peer.Write(first)
		require.NoError(t, err)
		require.NoError(t, <-done)
		require.True(t, old.IsClosed(), "last reservation should close the old socket")
	})
}

func TestUDPCancelAndRetransmit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, peer := net.Pipe()
		defer peer.Close()
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		writes := 0
		dc := NewDnsConn(TraditionalDnsConnOpts{}, reuseTestConn{conn, func(b []byte) (int, error) {
			writes++
			if writes == 2 {
				cancel(io.EOF)
			}
			return len(b), nil
		}})
		defer dc.Close()
		q := reuseTestQuery(t)
		for range 2 {
			x, _ := dc.ReserveNewQuery()
			require.NotNil(t, x, "losing a race should not retire the socket")
			_, err := x.ExchangeReserved(ctx, q)
			require.ErrorIs(t, err, io.EOF)
			require.Equal(t, 2, writes, "one initial send and one retransmit")
		}
	})
}

func TestPipelineCanceledBeforeDial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pt := NewPipelineTransport(PipelineOpts{DialContext: func(context.Context) (DnsConn, error) {
			t.Error("dialed after cancellation")
			return nil, io.EOF
		}})
		defer pt.Close()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		_, err := pt.ExchangeContext(ctx, reuseTestQuery(t))
		require.ErrorIs(t, err, context.Canceled)
	})
}

func TestCancelBlockedWrite(t *testing.T) {
	for _, mode := range []string{"reuse", "pipeline", "udp"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				conn, peer := net.Pipe()
				defer peer.Close() // Peer never reads.
				var exchange func(context.Context, []byte) (*[]byte, error)
				if mode == "reuse" {
					rt := NewReuseConnTransport(ReuseConnOpts{
						DialContext: func(context.Context) (NetConn, error) { return conn, nil },
					})
					defer rt.Close()
					exchange = rt.ExchangeContext
				} else {
					dc := NewDnsConn(TraditionalDnsConnOpts{WithLengthHeader: mode != "udp"}, conn)
					defer dc.Close()
					x, _ := dc.ReserveNewQuery()
					exchange = x.ExchangeReserved
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				time.AfterFunc(time.Millisecond, cancel)
				start := time.Now()
				_, err := exchange(ctx, reuseTestQuery(t))
				require.ErrorIs(t, err, context.Canceled)
				require.Equal(t, time.Millisecond, time.Since(start))
			})
		})
	}
}

func TestReuseStopsDialAfterDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var active atomic.Int32
		rt := NewReuseConnTransport(ReuseConnOpts{DialContext: func(ctx context.Context) (NetConn, error) {
			active.Add(1)
			defer active.Add(-1)
			<-ctx.Done()
			return nil, ctx.Err()
		}})
		defer rt.Close()
		for range 3 {
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
			_, err := rt.ExchangeContext(ctx, reuseTestQuery(t))
			cancel()
			require.ErrorIs(t, err, context.DeadlineExceeded)
			synctest.Wait()
			require.Zero(t, active.Load())
			time.Sleep(100 * time.Millisecond)
		}
	})
}

func TestUDPOversizeKeepsSocket(t *testing.T) { checkUDPOversize(t, syscall.EMSGSIZE) }
func checkUDPOversize(t *testing.T, sizeErr error) {
	t.Helper()
	conn, peer := net.Pipe()
	defer peer.Close()
	dc := NewDnsConn(TraditionalDnsConnOpts{}, reuseTestConn{conn, func([]byte) (int, error) { return 0, sizeErr }})
	defer dc.Close()
	_, err := dc.exchange(t.Context(), reuseTestQuery(t))
	require.ErrorIs(t, err, ErrPayloadOverFlow)
	require.False(t, dc.IsClosed())
}

func TestQueuedWriteDeadlineRetiresSocket(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, peer := net.Pipe()
		defer peer.Close()
		dc := NewDnsConn(TraditionalDnsConnOpts{}, conn)
		defer dc.Close()
		q := reuseTestQuery(t)
		first, _ := dc.ReserveNewQuery()
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		done := make(chan error, 1)
		go func() {
			_, err := first.ExchangeReserved(ctx, q)
			done <- err
		}()
		synctest.Wait()
		second, _ := dc.ReserveNewQuery()
		limited, cancel := context.WithTimeout(t.Context(), time.Millisecond)
		defer cancel()
		_, err := second.ExchangeReserved(limited, q)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.False(t, dc.IsClosed())
		next, _ := dc.ReserveNewQuery()
		require.Nil(t, next, "timed-out writer should retire the socket")
		stop()
		require.ErrorIs(t, <-done, context.Canceled)
		require.True(t, dc.IsClosed())
	})
}

package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/net/ipv4"
)

type udpTestHandler func(context.Context, *dns.Msg, QueryMeta) *dns.Msg

func (f udpTestHandler) Handle(ctx context.Context, q *dns.Msg, m QueryMeta, pack func(*dns.Msg) (*[]byte, error)) *[]byte {
	r := f(ctx, q, m)
	if r == nil {
		return nil
	}
	b, err := pack(r)
	if err != nil {
		panic(err)
	}
	return b
}

func listenTestUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { c.Close() })
	return c
}
func dialTestUDP(t *testing.T, c *net.UDPConn) *dns.Conn {
	t.Helper()
	client, err := net.DialUDP("udp4", nil, c.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	t.Cleanup(func() { client.Close() })
	require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
	return &dns.Conn{Conn: client}
}

func TestUDPBusyWorkers(t *testing.T) {
	for _, size := range []int{0, 1, 8} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			c := listenTestUDP(t)
			client := dialTestUDP(t, c)
			const slow = udpWorkers + 8
			entered := make(chan struct{}, slow)
			canceled := make(chan error, slow)
			h := udpTestHandler(func(ctx context.Context, q *dns.Msg, m QueryMeta) *dns.Msg {
				if q.Question[0].Name == "slow.test." {
					entered <- struct{}{}
					<-ctx.Done()
					canceled <- context.Cause(ctx)
					return nil
				}
				if !m.FromUDP || !m.ClientAddr.IsLoopback() {
					return nil
				}
				return new(dns.Msg).SetReply(q)
			})
			done := make(chan error, 1)
			go func() { done <- ServeUDP(c, h, UDPServerOpts{BatchSize: size}) }()
			for range slow {
				require.NoError(t, client.WriteMsg(new(dns.Msg).SetQuestion("slow.test.", dns.TypeA)))
				select {
				case <-entered:
				case <-time.After(3 * time.Second):
					t.Fatal("blocked behind earlier queries")
				}
			}
			// Every reusable handler is occupied, but a local hit must still run.
			q := new(dns.Msg).SetQuestion("fast.test.", dns.TypeA)
			require.NoError(t, client.WriteMsg(q))
			r, err := client.ReadMsg()
			require.NoError(t, err)
			require.Equal(t, q.Id, r.Id)
			require.Equal(t, q.Question, r.Question)
			require.NoError(t, c.Close())
			select {
			case err := <-done:
				require.ErrorIs(t, err, net.ErrClosed)
			case <-time.After(3 * time.Second):
				t.Fatal("listener failed to stop")
			}
			for range slow {
				select {
				case err := <-canceled:
					require.ErrorIs(t, err, errListenerCtxCanceled)
				case <-time.After(3 * time.Second):
					t.Fatal("missing cancellation")
				}
			}
		})
	}
}

func TestUDPConcurrencyLimit(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	busy := make(chan struct{}, 1)
	s := &udpServer{ctx: ctx, logger: zap.New(core), limit: 1, handler: udpTestHandler(func(ctx context.Context, _ *dns.Msg, _ QueryMeta) *dns.Msg {
		busy <- struct{}{}
		<-ctx.Done()
		return nil
	})}
	q, err := new(dns.Msg).SetQuestion("busy.test.", dns.TypeA).Pack()
	require.NoError(t, err)
	s.dispatch(q, nil, udpPeer{})
	<-busy
	for range 100 {
		s.dispatch(q, nil, udpPeer{})
	}
	require.Equal(t, int64(1), s.active.Load())
	require.Equal(t, 1, logs.Len())
	cancel()
	s.workers.Wait()
	require.Zero(t, s.active.Load())
	s.dispatch(q, nil, udpPeer{})
	s.workers.Wait()
	require.Len(t, busy, 1)
}

type partialBatch struct {
	sent  int
	calls int
}

func (b *partialBatch) ReadBatch([]ipv4.Message, int) (int, error) { return -1, errors.ErrUnsupported }
func (b *partialBatch) WriteBatch(m []ipv4.Message, _ int) (int, error) {
	b.calls++
	if b.sent < 0 {
		return -1, errors.ErrUnsupported
	}
	return b.sent, nil
}

func TestUDPPartialBatch(t *testing.T) {
	for _, sent := range []int{-1, 0, 2} {
		t.Run(fmt.Sprint(sent), func(t *testing.T) {
			dst := listenTestUDP(t)
			addr := dst.LocalAddr().(*net.UDPAddr)
			s := &udpServer{conn: listenTestUDP(t), logger: nopLogger, replies: make(chan udpReply, 4)}
			for i := range 4 {
				b := pool.GetBuf(1)
				(*b)[0] = byte(i)
				s.replies <- udpReply{peer: udpPeer{addr: addr.AddrPort(), batchAddr: addr}, payload: b}
			}
			close(s.replies)
			batch := &partialBatch{sent: sent}
			s.writeBatches(batch, 4)
			require.Equal(t, 1, batch.calls)
			require.NoError(t, dst.SetReadDeadline(time.Now().Add(time.Second)))
			// A completed prefix must not be retransmitted.
			for i := max(0, sent); i < 4; i++ {
				var buf [1]byte
				_, _, err := dst.ReadFromUDP(buf[:])
				require.NoError(t, err)
				require.Equal(t, byte(i), buf[0])
			}
		})
	}
}

func TestUDPBatchReadFallback(t *testing.T) {
	c := listenTestUDP(t)
	s := &udpServer{conn: c, logger: nopLogger, limit: 1, jobs: make(chan udpJob, 1)}
	done := make(chan error, 1)
	go func() { done <- s.readLoop(&partialBatch{}, 4, false) }()
	client := dialTestUDP(t, c)
	require.NoError(t, client.WriteMsg(new(dns.Msg).SetQuestion("test.", dns.TypeA)))
	select {
	case job := <-s.jobs:
		require.Equal(t, "test.", job.query.Question[0].Name)
	case <-time.After(time.Second):
		t.Fatal("single read fallback failed")
	}
	require.NoError(t, c.Close())
	require.ErrorIs(t, <-done, net.ErrClosed)
}

func TestUDPBatchAddresses(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux pktinfo and batching")
	}
	for _, network := range []string{"udp4", "udp6", "udp"} {
		t.Run(network, func(t *testing.T) {
			c, err := net.ListenUDP(network, &net.UDPAddr{})
			if err != nil && network == "udp6" {
				t.Skip(err)
			}
			require.NoError(t, err)
			defer c.Close()
			h := udpTestHandler(func(ctx context.Context, q *dns.Msg, _ QueryMeta) *dns.Msg { return new(dns.Msg).SetReply(q) })
			clientNet := "udp4"
			ip := net.IPv4(127, 0, 0, 2)
			if network == "udp6" {
				clientNet = "udp6"
				ip = net.IPv6loopback
			}
			// Queue requests before starting the listener to exercise a real batch.
			var clients []*dns.Conn
			for i := range 8 {
				if clientNet == "udp4" {
					ip = net.IPv4(127, 0, 0, byte(2+i))
				}
				cc, err := net.DialUDP(clientNet, nil, &net.UDPAddr{IP: ip, Port: c.LocalAddr().(*net.UDPAddr).Port})
				require.NoError(t, err)
				defer cc.Close()
				require.NoError(t, cc.SetDeadline(time.Now().Add(3*time.Second)))
				client := &dns.Conn{Conn: cc}
				clients = append(clients, client)
				q := new(dns.Msg).SetQuestion(fmt.Sprintf("q%d.test.", i), dns.TypeA)
				q.Id = uint16(i)
				require.NoError(t, client.WriteMsg(q))
			}
			done := make(chan error, 1)
			go func() { done <- ServeUDP(c, h, UDPServerOpts{BatchSize: 4}) }()
			for i, client := range clients {
				r, err := client.ReadMsg()
				require.NoError(t, err)
				require.Equal(t, uint16(i), r.Id)
				require.Equal(t, fmt.Sprintf("q%d.test.", i), r.Question[0].Name)
			}
			require.NoError(t, c.Close())
			require.ErrorIs(t, <-done, net.ErrClosed)
		})
	}
}

// Simulate a busy resolver on a quiet socket. A short first batch must
// cause subsequent reads to use the single-packet path for a full window.
type shortUDPBatch struct {
	partialBatch
	first  chan struct{}
	second chan struct{}
}

func (b *shortUDPBatch) ReadBatch(_ []ipv4.Message, _ int) (int, error) {
	b.calls++
	if b.calls == 1 {
		close(b.first)
		return 0, nil
	}
	close(b.second)
	return -1, net.ErrClosed
}

func TestUDPBatchBackoff(t *testing.T) {
	c := listenTestUDP(t)
	s := &udpServer{conn: c, logger: nopLogger, limit: 4096, jobs: make(chan udpJob, udpBatchThreshold)}
	s.active.Store(udpBatchThreshold)
	b := &shortUDPBatch{first: make(chan struct{}), second: make(chan struct{})}
	done := make(chan error, 1)
	go func() { done <- s.readLoop(b, defaultUDPBatchSize, true) }()
	select {
	case <-b.first:
	case <-time.After(3 * time.Second):
		t.Fatal("no batch attempt")
	}
	client := dialTestUDP(t, c)
	q := new(dns.Msg).SetQuestion("cooldown.test.", dns.TypeA)
	for range udpBatchThreshold {
		require.NoError(t, client.WriteMsg(q))
		select {
		case <-s.jobs:
		case <-time.After(3 * time.Second):
			t.Fatal("single read did not deliver query")
		}
	}
	select {
	case <-b.second:
	case <-time.After(3 * time.Second):
		t.Fatal("no batch retry")
	}
	require.ErrorIs(t, <-done, net.ErrClosed)
}

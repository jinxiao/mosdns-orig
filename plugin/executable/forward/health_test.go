package fastforward

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestHealthCheckConfig(t *testing.T) {
	cfg, err := (HealthCheck{Enabled: true}).validate()
	require.NoError(t, err)
	require.Equal(t, HealthCheck{
		Enabled: true, FailureThreshold: 3, Interval: 5000, Timeout: 2000, Domain: ".",
	}, cfg)
	args := &Args{Upstreams: []UpstreamConfig{{Tag: "test", Addr: "127.0.0.1"}}}
	for _, invalid := range []HealthCheck{
		{FailureThreshold: -1}, {Interval: 99}, {Interval: 86400001},
		{Timeout: -1}, {Timeout: 60001}, {Domain: "bad..test"},
		{Domain: "a b"}, {Domain: strings.Repeat("x", 64)},
		{Domain: strings.Repeat("a.", 128)},
	} {
		args.HealthCheck = invalid
		_, err = CheckForward(args)
		require.ErrorContains(t, err, "health_check", "%+v", invalid)
		_, err = NewForward(args, Opts{})
		require.ErrorContains(t, err, "health_check", "%+v", invalid)
	}

	args.HealthCheck = cfg
	f, err := CheckForward(args)
	require.NoError(t, err)
	require.Nil(t, f.health)
	require.Nil(t, f.tag2Upstream["test"].health)
	require.NoError(t, f.Close())

	args.HealthCheck = HealthCheck{}
	f, err = NewForward(args, Opts{})
	require.NoError(t, err)
	defer f.Close()
	require.Nil(t, f.health)
	h := f.us[0].health
	require.Nil(t, h)
	h.record(io.EOF)
	require.True(t, h.healthy())
	require.Equal(t, "disabled", h.state())
}

func TestHealthUDPForward(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	var clients, probes atomic.Int32
	var restored atomic.Bool
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg).SetRcode(q, dns.RcodeNameError)
		name := q.Question[0].Name
		if name == "probe.test." {
			probes.Add(1)
		} else {
			clients.Add(1)
		}
		if name == "servfail.test." {
			r.Rcode = dns.RcodeServerFailure
		} else if !restored.Load() {
			r.Question[0].Name = "wrong.test."
		}
		_ = w.WriteMsg(r)
	})}
	go server.ActivateAndServe()
	defer server.Shutdown()
	f, err := NewForward(&Args{
		Upstreams:   []UpstreamConfig{{Addr: conn.LocalAddr().String()}},
		HealthCheck: HealthCheck{Enabled: true, FailureThreshold: 2, Interval: 100, Domain: "probe.test"},
	}, Opts{})
	require.NoError(t, err)
	defer f.Close()
	ask := func(name string) error {
		q := query_context.NewContext(new(dns.Msg).SetQuestion(name, dns.TypeA))
		return f.Exec(t.Context(), q)
	}
	require.Error(t, ask("client.test."))
	require.NoError(t, ask("servfail.test.")) // A DNS error resets the failure streak.
	require.Error(t, ask("client.test."))
	require.Error(t, ask("client.test."))
	require.ErrorIs(t, ask("client.test."), errUnavailable)
	require.Equal(t, int32(4), clients.Load())

	restored.Store(true)
	u := f.us[0]
	require.Eventually(t, u.health.healthy, 3*time.Second, 10*time.Millisecond)
	require.Positive(t, probes.Load())
	require.NoError(t, ask("client.test."))
	require.Equal(t, int32(5), clients.Load())
	require.Equal(t, uint64(5), u.stats().Queries, "probes must not count as client queries")
	require.Equal(t, uint64(3), u.stats().Failures)
}

type probeFunc func(context.Context, []byte) (*[]byte, error)

func (f probeFunc) ExchangeContext(ctx context.Context, wire []byte) (*[]byte, error) {
	return f(ctx, wire)
}

func (probeFunc) Close() error { return nil }

func TestHealthRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg, err := (HealthCheck{Enabled: true, Domain: "probe.test", FailureThreshold: 2, Interval: 100}).validate()
		require.NoError(t, err)
		probes := make(chan dns.Question, 3)
		first := true
		u := &upstreamWrapper{u: probeFunc(func(ctx context.Context, wire []byte) (*[]byte, error) {
			q := new(dns.Msg)
			if err := q.Unpack(wire); err != nil {
				return nil, err
			}
			probes <- q.Question[0]
			r := new(dns.Msg).SetRcode(q, dns.RcodeNameError)
			if first {
				first = false
				r.Id++ // A mismatched reply must not restore the upstream.
			}
			reply, err := r.Pack()
			if err != nil {
				return nil, err
			}
			return wireReply(reply).ExchangeContext(ctx, wire)
		})}
		m := startHealthMonitor(cfg, []*upstreamWrapper{u})
		defer m.close()
		h := u.health
		advance := func(d time.Duration) {
			time.Sleep(d)
			synctest.Wait()
		}
		advance(time.Minute)
		require.Empty(t, probes)
		h.record(io.EOF)
		h.record(nil)
		h.record(context.DeadlineExceeded)
		h.record(fmt.Errorf("exchange: %w", context.Canceled))
		require.Equal(t, "healthy", h.state())
		h.record(dns.ErrRdata)
		h.record(nil) // Late client success must not undo the ejection.
		require.False(t, h.healthy())
		require.Equal(t, "unhealthy", h.state())
		advance(99 * time.Millisecond)
		require.Empty(t, probes)
		advance(time.Millisecond)
		want := dns.Question{Name: "probe.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
		require.Len(t, probes, 1)
		require.Equal(t, want, <-probes)
		require.Equal(t, "unhealthy", h.state())
		advance(100 * time.Millisecond)
		require.True(t, h.healthy())
		require.Equal(t, "healthy", h.state())
		h.record(io.EOF)
		advance(time.Minute)
		require.Len(t, probes, 1)
		require.Equal(t, want, <-probes)
	})
}

func TestHealthProbeTimeoutAndClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg, err := (HealthCheck{Enabled: true, FailureThreshold: 1, Interval: 100, Timeout: 200}).validate()
		require.NoError(t, err)
		stopped := make(chan error, 2)
		u := &upstreamWrapper{u: probeFunc(func(ctx context.Context, _ []byte) (*[]byte, error) {
			<-ctx.Done()
			stopped <- ctx.Err()
			return nil, ctx.Err()
		})}
		m := startHealthMonitor(cfg, []*upstreamWrapper{u})
		defer m.close()
		for range 32 {
			go u.health.record(io.EOF)
		}
		synctest.Wait()
		time.Sleep(100 * time.Millisecond)
		synctest.Wait()
		require.Equal(t, "probing", u.health.state())
		require.False(t, u.health.healthy())
		time.Sleep(299 * time.Millisecond)
		synctest.Wait()
		require.Len(t, stopped, 1)
		require.ErrorIs(t, <-stopped, context.DeadlineExceeded)
		require.Equal(t, "unhealthy", u.health.state())
		time.Sleep(time.Millisecond)
		synctest.Wait()
		require.Equal(t, "probing", u.health.state())
		m.close()
		require.Len(t, stopped, 1)
		require.ErrorIs(t, <-stopped, context.Canceled)
	})
}

func TestHealthBoundsSimultaneousProbes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg, err := (HealthCheck{Enabled: true, FailureThreshold: 1, Interval: 100}).validate()
		require.NoError(t, err)
		blocked := probeFunc(func(ctx context.Context, _ []byte) (*[]byte, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		})
		us := make([]*upstreamWrapper, maxConcurrentQueries*10)
		for i := range us {
			us[i] = &upstreamWrapper{u: blocked}
		}
		m := startHealthMonitor(cfg, us)
		defer m.close()
		for _, u := range us {
			u.health.record(io.EOF)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		active := 0
		for _, u := range us {
			if u.health.state() == "probing" {
				active++
			}
			require.False(t, u.health.healthy())
		}
		require.Equal(t, maxConcurrentQueries, active)
	})
}

func BenchmarkHealthSuccess(b *testing.B) {
	cfg, err := (HealthCheck{Enabled: true}).validate()
	require.NoError(b, err)
	u := &upstreamWrapper{}
	m := startHealthMonitor(cfg, []*upstreamWrapper{u})
	defer m.close()
	for b.Loop() {
		if u.health.healthy() {
			u.health.record(nil)
		}
	}
}

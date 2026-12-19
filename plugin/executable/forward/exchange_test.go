package fastforward

import (
	"context"
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/pkg/upstream/transport"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence"
	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func TestPolicyCheck(t *testing.T) {
	for _, args := range []Args{{Strategy: "random"}, {Strategy: "round_robin", Concurrent: 2}, {Timeout: -1}, {Timeout: 60001}, {Retries: -1}, {Retries: 4}} {
		args.Upstreams = []UpstreamConfig{{Addr: "127.0.0.1"}}
		_, err := CheckForward(&args)
		require.Error(t, err)
		_, err = NewForward(&args, Opts{})
		require.Error(t, err)
	}
}

func newTestQuery() *query_context.Context {
	return query_context.NewContext(new(dns.Msg).SetQuestion("example.test.", dns.TypeA))
}

func TestWinnerCancelsOtherAttempt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := newTestQuery()
		q.TrackResponseSource = true
		f := fixedForward(t, new(dns.Msg).SetReply(q.Q()))
		logs, observed := observer.New(zap.WarnLevel)
		f.logger = zap.New(logs)
		f.args.Concurrent = 3
		started := make(chan struct{})
		slow := newWrapper(1, UpstreamConfig{Tag: "slow"}, "group")
		slow.u = probeFunc(func(ctx context.Context, _ []byte) (*[]byte, error) {
			close(started)
			<-ctx.Done()
			return nil, io.ErrClosedPipe
		})
		good := f.us[0].u
		f.us[0].u = probeFunc(func(ctx context.Context, b []byte) (*[]byte, error) {
			<-started
			return good.ExchangeContext(ctx, b)
		})
		f.us = append(f.us, slow)
		cfg, err := (HealthCheck{Enabled: true, FailureThreshold: 1}).validate()
		require.NoError(t, err)
		f.health = startHealthMonitor(cfg, f.us)
		defer f.Close()
		start := time.Now()
		require.NoError(t, f.Exec(t.Context(), q))
		synctest.Wait()
		require.Zero(t, time.Since(start))
		require.EqualValues(t, 1, slow.canceled.Load())
		require.Zero(t, slow.stats().Queries)
		require.Equal(t, "healthy", slow.stats().Health)
		require.Zero(t, observed.Len())
		require.EqualValues(t, 1, f.us[0].stats().Queries)
		require.Zero(t, f.failed.Load())
	})
}

func TestBudgetAndRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := newTestQuery()
		f := fixedForward(t, new(dns.Msg).SetReply(q.Q()))
		f.args = &Args{Timeout: 300, Retries: 1, Strategy: "round_robin"}
		f.us[0].cfg.Tag = "first"
		f.us[0].u = probeFunc(func(ctx context.Context, _ []byte) (*[]byte, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		})
		second := fixedForward(t, new(dns.Msg).SetReply(q.Q())).us[0]
		f.us = append(f.us, second)

		// A shorter caller deadline supersedes the configured total.
		start := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		require.NoError(t, f.Exec(ctx, q))
		require.Equal(t, 50*time.Millisecond, time.Since(start))
		require.EqualValues(t, 1, f.us[0].stats().Timeouts)
		require.EqualValues(t, 1, second.stats().Queries)
		require.Zero(t, f.failed.Load())

		f.us = f.us[:1]
		start = time.Now()
		require.ErrorIs(t, f.Exec(t.Context(), newTestQuery()), context.DeadlineExceeded)
		require.Equal(t, 300*time.Millisecond, time.Since(start))
		require.EqualValues(t, 3, f.us[0].stats().Timeouts)
		require.EqualValues(t, 1, f.failed.Load())
		reg := prometheus.NewPedanticRegistry()
		require.NoError(t, f.RegisterMetricsTo(reg))
		families, err := reg.Gather()
		require.NoError(t, err)
		counters := map[string]float64{}
		for _, m := range families {
			counters[m.GetName()] = m.Metric[0].GetCounter().GetValue()
		}
		for name, want := range map[string]float64{"query_total": 3, "err_total": 3, "timeout_total": 3, "canceled_total": 0, "all_failed_total": 1} {
			require.Contains(t, counters, name)
			require.Equal(t, want, counters[name], name)
		}
	})
}

func TestCallerCancellation(t *testing.T) {
	f := fixedForward(t, new(dns.Msg))
	f.args.Retries = 3
	cause := errors.New("parent stopped")
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	f.us[0].u = probeFunc(func(ctx context.Context, _ []byte) (*[]byte, error) {
		cancel(cause)
		return nil, context.Cause(ctx)
	})
	for range 2 {
		require.ErrorIs(t, f.Exec(ctx, newTestQuery()), cause)
	}
	require.EqualValues(t, 1, f.us[0].canceled.Load())
	require.Zero(t, f.us[0].stats().Queries)
	require.Zero(t, f.failed.Load())
}

func TestRotationAndQuickSubset(t *testing.T) {
	f := &Forward{args: &Args{Strategy: "round_robin"}, logger: zap.NewNop(), tag2Upstream: map[string]*upstreamWrapper{}}
	var order []string
	for i, tag := range []string{"a", "b", "c"} {
		u := newWrapper(i, UpstreamConfig{Tag: tag}, "group")
		u.u = probeFunc(func(context.Context, []byte) (*[]byte, error) {
			order = append(order, tag)
			return nil, io.EOF
		})
		f.us = append(f.us, u)
		f.tag2Upstream[tag] = u
	}
	subset, err := f.QuickConfigureExec("c c a")
	require.NoError(t, err)
	for range 3 {
		require.ErrorIs(t, f.Exec(t.Context(), newTestQuery()), errAllFailed)
		require.ErrorIs(t, subset.(sequence.Executable).Exec(t.Context(), newTestQuery()), errAllFailed)
	}
	require.Equal(t, []string{"a", "c", "b", "a", "c", "c"}, order)
	f.args = ParseArgs("127.0.0.1 127.0.0.1")
	require.Len(t, f.args.Upstreams, 1)
	single, err := f.QuickConfigureExec("b b")
	require.NoError(t, err)
	require.ErrorIs(t, single.(sequence.Executable).Exec(t.Context(), newTestQuery()), errAllFailed)
	require.EqualValues(t, 2, f.us[1].stats().Queries)
}

func TestDNSRepliesDoNotRetry(t *testing.T) {
	for _, rcode := range []int{dns.RcodeSuccess, dns.RcodeNameError, dns.RcodeRefused, dns.RcodeServerFailure} {
		q := newTestQuery()
		f := fixedForward(t, new(dns.Msg).SetRcode(q.Q(), rcode))
		f.args = &Args{Concurrent: 2, Retries: 2}
		failed := newWrapper(1, UpstreamConfig{}, "test")
		failed.u = probeFunc(func(context.Context, []byte) (*[]byte, error) { return nil, io.EOF })
		f.us = append(f.us, failed)
		require.NoError(t, f.Exec(t.Context(), q))
		require.Equal(t, rcode, q.R().Rcode)
		require.EqualValues(t, 1, f.us[0].stats().Queries)
		require.Zero(t, f.us[0].stats().Failures)
	}
}

func TestRaceTimeoutAndFallback(t *testing.T) {
	for _, fallback := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			q := newTestQuery()
			f := fixedForward(t, new(dns.Msg).SetRcode(q.Q(), dns.RcodeRefused))
			f.args = &Args{Timeout: 200, Concurrent: 2}
			silent := probeFunc(func(ctx context.Context, _ []byte) (*[]byte, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			})
			if !fallback {
				f.us[0].u = silent
			}
			other := newWrapper(1, UpstreamConfig{}, "test")
			other.u = silent
			f.us = append(f.us, other)
			start := time.Now()
			err := f.Exec(t.Context(), q)
			synctest.Wait()
			require.Equal(t, 200*time.Millisecond, time.Since(start))
			require.EqualValues(t, 1, other.stats().Timeouts)
			if fallback {
				require.NoError(t, err)
				require.Equal(t, dns.RcodeRefused, q.R().Rcode)
				require.Zero(t, f.failed.Load())
			} else {
				require.ErrorIs(t, err, context.DeadlineExceeded)
				require.EqualValues(t, 1, f.us[0].stats().Timeouts)
				require.EqualValues(t, 1, f.failed.Load())
			}
		})
	}
}

func TestRetryWaitsForEjection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &Forward{args: &Args{Timeout: 100, Retries: 1, Concurrent: 2}, logger: zap.NewNop()}
		for i := range 2 {
			u := newWrapper(i, UpstreamConfig{}, "test")
			u.u = probeFunc(func(ctx context.Context, _ []byte) (*[]byte, error) {
				<-ctx.Done()
				time.Sleep(time.Millisecond) // Transport is still retiring its socket.
				return nil, ctx.Err()
			})
			f.us = append(f.us, u)
		}
		cfg, err := (HealthCheck{Enabled: true, FailureThreshold: 1}).validate()
		require.NoError(t, err)
		f.health = startHealthMonitor(cfg, f.us)
		defer f.Close()
		require.ErrorIs(t, f.Exec(t.Context(), newTestQuery()), context.DeadlineExceeded)
		time.Sleep(2 * time.Millisecond)
		for _, u := range f.us {
			require.EqualValues(t, 1, u.stats().Timeouts)
			require.False(t, u.health.healthy())
		}
	})
}

func TestRequestTooLargeDoesNotEject(t *testing.T) {
	for _, err := range []error{transport.ErrPayloadOverFlow, syscall.EMSGSIZE} {
		f := fixedForward(t, new(dns.Msg))
		u := f.us[0]
		u.u = probeFunc(func(context.Context, []byte) (*[]byte, error) { return nil, err })
		cfg, e := (HealthCheck{Enabled: true, FailureThreshold: 1}).validate()
		require.NoError(t, e)
		f.health = startHealthMonitor(cfg, f.us)
		require.Error(t, f.Exec(t.Context(), newTestQuery()))
		f.Close()
		require.True(t, u.health.healthy())
	}
}

func TestTransportDeadline(t *testing.T) {
	for _, n := range []int{1, 2} {
		f := &Forward{args: &Args{Concurrent: n}, logger: zap.NewNop()}
		for i := range n {
			u := newWrapper(i, UpstreamConfig{}, "test")
			u.u = probeFunc(func(context.Context, []byte) (*[]byte, error) { return nil, context.DeadlineExceeded })
			f.us = append(f.us, u)
		}
		require.ErrorIs(t, f.Exec(t.Context(), newTestQuery()), context.DeadlineExceeded)
	}
}

// Include a DNS entry deadline and a real loopback UDP round trip.
func BenchmarkLocalUDP(b *testing.B) {
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer c.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, p, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			buf[2] |= 128
			if _, err = c.WriteTo(buf[:n], p); err != nil {
				return
			}
		}
	}()
	f, err := NewForward(&Args{Upstreams: []UpstreamConfig{{Addr: c.LocalAddr().String()}}}, Opts{})
	if err != nil {
		b.Fatal(err)
	}
	defer f.Close()
	q := query_context.NewContext(new(dns.Msg).SetQuestion("example.test.", dns.TypeA))
	ctx := b.Context()
	b.ReportAllocs()
	for b.Loop() {
		p, cancel := context.WithTimeout(ctx, 5*time.Second)
		err = f.Exec(p, q)
		cancel()
		if err != nil {
			b.Fatal(err)
		}
	}
}

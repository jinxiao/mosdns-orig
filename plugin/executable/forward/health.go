package fastforward

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/upstream"
	"github.com/miekg/dns"
)

// HealthCheck controls passive failure detection and active recovery.
type HealthCheck struct {
	Enabled          bool   `yaml:"enabled"`
	FailureThreshold int    `yaml:"failure_threshold"`
	Interval         int    `yaml:"interval_ms"`
	Timeout          int    `yaml:"timeout_ms"`
	Domain           string `yaml:"domain"`
}

func (c HealthCheck) validate() (HealthCheck, error) {
	if c.FailureThreshold == 0 {
		c.FailureThreshold = 3
	}
	if c.Interval == 0 {
		c.Interval = 5000
	}
	if c.Timeout == 0 {
		c.Timeout = 2000
	}
	if c.FailureThreshold < 1 {
		return c, errors.New("health_check.failure_threshold must be positive")
	}
	if c.Interval < 100 || c.Interval > 86400000 {
		return c, errors.New("health_check.interval_ms must be between 100 and 86400000")
	}
	if c.Timeout < 1 || c.Timeout > 60000 {
		return c, errors.New("health_check.timeout_ms must be between 1 and 60000")
	}
	c.Domain = dns.Fqdn(c.Domain)
	const allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_."
	if _, ok := dns.IsDomainName(c.Domain); !ok || len(c.Domain) > 254 || strings.Trim(c.Domain, allowed) != "" {
		return c, errors.New("invalid health_check.domain")
	}
	return c, nil
}

type upstreamHealth struct {
	// Nonnegative counts mean healthy. Only the probe worker can move
	// an ejected upstream back to healthy, even with queries in flight.
	failures atomic.Int64
	monitor  *healthMonitor
	u        upstream.Upstream
}

const (
	unhealthy = -1
	probing   = -2
)

func (h *upstreamHealth) healthy() bool {
	return h == nil || h.failures.Load() >= 0
}

func (h *upstreamHealth) state() string {
	if h == nil {
		return "disabled"
	}
	switch h.failures.Load() {
	case unhealthy:
		return "unhealthy"
	case probing:
		return "probing"
	default:
		return "healthy"
	}
}

func (h *upstreamHealth) record(err error) {
	if h == nil || errors.Is(err, context.Canceled) {
		return
	}
	for {
		n := h.failures.Load()
		if n < 0 || (n == 0 && err == nil) {
			return
		}
		var next int64
		if err != nil {
			next = n + 1
			if next >= int64(h.monitor.cfg.FailureThreshold) {
				next = unhealthy
			}
		}
		if h.failures.CompareAndSwap(n, next) {
			if next == unhealthy {
				h.schedule()
			}
			return
		}
	}
}

type healthMonitor struct {
	cfg     HealthCheck
	queue   chan pendingProbe
	cancel  context.CancelFunc
	workers sync.WaitGroup
}

type pendingProbe struct {
	h   *upstreamHealth
	due time.Time
}

func startHealthMonitor(cfg HealthCheck, us []*upstreamWrapper) *healthMonitor {
	if !cfg.Enabled {
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	m := &healthMonitor{cfg: cfg, queue: make(chan pendingProbe, len(us)), cancel: cancel}
	for _, u := range us {
		u.health = &upstreamHealth{monitor: m, u: u.u}
	}
	for range min(len(us), maxConcurrentQueries) {
		m.workers.Go(func() { m.run(ctx) })
	}
	return m
}

func (m *healthMonitor) close() {
	if m != nil {
		m.cancel()
		m.workers.Wait()
	}
}

func (h *upstreamHealth) schedule() {
	// Only the first ejection or a failed probe enqueues work. One slot
	// per upstream is enough even if a client query completes after Close.
	m := h.monitor
	m.queue <- pendingProbe{h, time.Now().Add(time.Duration(m.cfg.Interval) * time.Millisecond)}
}

func (m *healthMonitor) run(ctx context.Context) {
	for {
		var p pendingProbe
		select {
		case <-ctx.Done():
			return
		case p = <-m.queue:
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(p.due)):
		}
		p.h.failures.Store(probing)
		if m.probe(ctx, p.h.u) {
			p.h.failures.Store(0)
		} else {
			p.h.failures.Store(unhealthy)
			if ctx.Err() != nil {
				return
			}
			p.h.schedule()
		}
	}
}

func (m *healthMonitor) probe(ctx context.Context, u upstream.Upstream) bool {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(m.cfg.Timeout)*time.Millisecond)
	defer cancel()
	q := new(dns.Msg).SetQuestion(m.cfg.Domain, dns.TypeA)
	wire, err := q.Pack()
	if err != nil || ctx.Err() != nil {
		return false
	}
	// Use the regular reply checks without recording a client query.
	_, err = upstream.ExchangeMsg(ctx, u, wire, q.Question[0])
	return err == nil && ctx.Err() == nil
}

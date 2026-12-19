/*
 * Copyright (C) 2020-2022, IrineSistiana
 *
 * This file is part of mosdns.
 *
 * mosdns is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * mosdns is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package fastforward

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
	"github.com/IrineSistiana/mosdns/v5/pkg/status"
	"github.com/IrineSistiana/mosdns/v5/pkg/upstream"
	"github.com/IrineSistiana/mosdns/v5/pkg/upstream/transport"
	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus"
)

type upstreamWrapper struct {
	health                                           *upstreamHealth
	idx                                              int
	u                                                upstream.Upstream
	cfg                                              UpstreamConfig
	queryTotal                                       prometheus.Counter
	labels                                           prometheus.Labels
	replies, failures, timeouts, canceled, latencyNS atomic.Uint64
	thread                                           prometheus.Gauge
	responseLatency                                  prometheus.Histogram

	connOpened prometheus.Counter
	connClosed prometheus.Counter
}

func (uw *upstreamWrapper) OnEvent(typ upstream.Event) {
	switch typ {
	case upstream.EventConnOpen:
		uw.connOpened.Inc()
	case upstream.EventConnClose:
		uw.connClosed.Inc()
	}
}

// newWrapper inits all metrics.
// Note: upstreamWrapper.u still needs to be set.
func newWrapper(idx int, cfg UpstreamConfig, pluginTag string) *upstreamWrapper {
	lb := map[string]string{"upstream": cfg.Tag, "tag": pluginTag}
	return &upstreamWrapper{
		idx: idx,
		cfg: cfg,
		queryTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "query_total",
			Help:        "The total number of queries processed by this upstream",
			ConstLabels: lb,
		}),
		labels: lb,
		thread: prometheus.NewGauge(prometheus.GaugeOpts{
			Name:        "thread",
			Help:        "The number of threads (queries) that are currently being processed",
			ConstLabels: lb,
		}),
		responseLatency: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:        "response_latency_millisecond",
			Help:        "The response latency in millisecond",
			Buckets:     []float64{1, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000},
			ConstLabels: lb,
		}),

		connOpened: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "conn_opened_total",
			Help:        "The total number of connections that are opened",
			ConstLabels: lb,
		}),
		connClosed: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "conn_closed_total",
			Help:        "The total number of connections that are closed",
			ConstLabels: lb,
		}),
	}
}

func (uw *upstreamWrapper) registerMetricsTo(r prometheus.Registerer) error {
	for _, collector := range [...]prometheus.Collector{
		uw.queryTotal,
		uw.counter("err_total", "Failed attempts, excluding cancellations.", &uw.failures),
		uw.counter("timeout_total", "Failed attempts due to a timeout.", &uw.timeouts),
		uw.counter("canceled_total", "Attempts canceled by a caller or another winner.", &uw.canceled),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "healthy", Help: "Whether the upstream is eligible for queries (1 when checks are disabled).", ConstLabels: uw.labels,
		}, func() float64 {
			if uw.health.healthy() {
				return 1
			}
			return 0
		}),
		uw.thread,
		uw.responseLatency,
		uw.connOpened,
		uw.connClosed,
	} {
		if err := r.Register(collector); err != nil {
			return err
		}
	}
	return nil
}

func (uw *upstreamWrapper) counter(name, help string, v *atomic.Uint64) prometheus.CounterFunc {
	return prometheus.NewCounterFunc(prometheus.CounterOpts{Name: name, Help: help, ConstLabels: uw.labels}, func() float64 { return float64(v.Load()) })
}

func (uw *upstreamWrapper) stats() status.UpstreamStats {
	timeouts := uw.timeouts.Load()
	failures := uw.failures.Load()
	replies := uw.replies.Load()
	s := status.UpstreamStats{Health: uw.health.state(), Queries: replies + failures, Failures: failures, Timeouts: timeouts}
	if replies != 0 {
		s.AvgLatencyMS = float64(uw.latencyNS.Load()) / float64(replies) / float64(time.Millisecond)
	}
	return s
}

func (uw *upstreamWrapper) exchangeMsg(ctx context.Context, m []byte, question dns.Question) (*dns.Msg, error) {
	uw.queryTotal.Inc()
	uw.thread.Inc()
	start := time.Now()
	r, err := upstream.ExchangeMsg(ctx, uw.u, m, question)
	uw.thread.Dec()

	// The caller may use a custom cancel cause, or the transport may
	// return a socket error while tearing down the canceled request.
	switch ctx.Err() {
	case context.Canceled:
		uw.canceled.Add(1)
		return nil, context.Canceled
	case context.DeadlineExceeded:
		r, err = nil, context.DeadlineExceeded
	}
	// A local message size limit says nothing about upstream health.
	if err == nil || (!errors.Is(err, transport.ErrPayloadOverFlow) && !errors.Is(err, syscall.EMSGSIZE)) {
		uw.health.record(err)
	}
	if err == nil {
		elapsed := time.Since(start)
		uw.latencyNS.Add(uint64(elapsed))
		uw.replies.Add(1)
		uw.responseLatency.Observe(float64(elapsed) / float64(time.Millisecond))
	} else {
		uw.failures.Add(1)
		if isTimeout(err) {
			uw.timeouts.Add(1)
		}
	}
	return r, err
}

func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	e, ok := errors.AsType[net.Error](err)
	return ok && e.Timeout()
}

func (uw *upstreamWrapper) Close() error {
	return uw.u.Close()
}

func copyPayload(b *[]byte) *[]byte {
	bc := pool.GetBuf(len(*b))
	copy(*bc, *b)
	return bc
}

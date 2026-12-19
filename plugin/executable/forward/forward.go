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
	"crypto/tls"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/pkg/status"
	"github.com/IrineSistiana/mosdns/v5/pkg/upstream"
	"github.com/IrineSistiana/mosdns/v5/pkg/utils"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence"
	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/zap"
)

const PluginType = "forward"

func init() {
	coremain.RegNewPluginFunc(PluginType, Init, func() any { return new(Args) })
	sequence.MustRegExecQuickSetup(PluginType, quickSetup)
}

const (
	maxConcurrentQueries = 3
	queryTimeout         = time.Second * 5
)

type Args struct {
	Upstreams  []UpstreamConfig `yaml:"upstreams"`
	Concurrent int              `yaml:"concurrent"`

	Strategy    string      `yaml:"strategy"`
	Timeout     int         `yaml:"timeout_ms"`
	Retries     int         `yaml:"retries"`
	HealthCheck HealthCheck `yaml:"health_check"`

	// Global options.
	Socks5       string `yaml:"socks5"`
	SoMark       int    `yaml:"so_mark"`
	BindToDevice string `yaml:"bind_to_device"`
	Bootstrap    string `yaml:"bootstrap"`
	BootstrapVer int    `yaml:"bootstrap_version"`
}

type UpstreamConfig struct {
	Tag         string   `yaml:"tag"`
	Addr        string   `yaml:"addr"` // Required.
	DialAddr    string   `yaml:"-"`    // Legacy Go callers. YAML scalars decode as one-element lists.
	DialAddrs   []string `yaml:"dial_addr"`
	IdleTimeout int      `yaml:"idle_timeout"`

	// Deprecated: This option has no affect.
	// TODO: (v6) Remove this option.
	MaxConns           int  `yaml:"max_conns"`
	EnablePipeline     bool `yaml:"enable_pipeline"`
	EnableHTTP3        bool `yaml:"enable_http3"`
	InsecureSkipVerify bool `yaml:"insecure_skip_verify"`

	Socks5       string `yaml:"socks5"`
	SoMark       int    `yaml:"so_mark"`
	BindToDevice string `yaml:"bind_to_device"`
	Bootstrap    string `yaml:"bootstrap"`
	BootstrapVer int    `yaml:"bootstrap_version"`
}

func Init(bp *coremain.BP, args any) (any, error) {
	f, err := NewForward(args.(*Args), Opts{Logger: bp.L(), MetricsTag: bp.Tag()})
	if err != nil {
		return nil, err
	}
	if err := f.RegisterMetricsTo(prometheus.WrapRegistererWithPrefix(PluginType+"_", bp.M().GetMetricsReg())); err != nil {
		_ = f.Close()
		return nil, err
	}
	if svc := bp.M().Status(); svc != nil {
		var p status.Plugin
		for _, up := range f.us {
			p.Upstreams = append(p.Upstreams, up.cfg.Tag)
			if svc.DetailsEnabled() {
				p.Endpoints = append(p.Endpoints, status.NewEndpoint(up.cfg.Tag, up.cfg.Addr))
			}
		}
		p.UpstreamStats = func(index int) status.UpstreamStats { return f.us[index].stats() }
		svc.Register(bp.Tag(), p)
	}
	return f, nil
}

var _ sequence.Executable = (*Forward)(nil)
var _ sequence.QuickConfigurableExec = (*Forward)(nil)

type Forward struct {
	args       *Args
	health     *healthMonitor
	next       atomic.Uint64
	failed     atomic.Uint64
	metricsTag string

	logger       *zap.Logger
	us           []*upstreamWrapper
	tag2Upstream map[string]*upstreamWrapper // for fast tag lookup only.
}

type Opts struct {
	Logger     *zap.Logger
	MetricsTag string
}

// NewForward inits a Forward from given args.
// args must contain at least one upstream.
func NewForward(args *Args, opt Opts) (*Forward, error) {
	return newForward(args, opt, false)
}

// CheckForward validates the addresses and builds the tag index used by
// QuickConfigureExec. The resulting object has no active transports.
func CheckForward(args *Args) (*Forward, error) {
	return newForward(args, Opts{}, true)
}

func newForward(args *Args, opt Opts, checkOnly bool) (*Forward, error) {
	if len(args.Upstreams) == 0 {
		return nil, errors.New("no upstream is configured")
	}
	if args.Timeout < 0 || args.Timeout > 60000 {
		return nil, errors.New("timeout_ms must be between 0 and 60000")
	}
	if args.Retries < 0 || args.Retries > 3 {
		return nil, errors.New("retries must be between 0 and 3")
	}
	switch args.Strategy {
	case "", "race":
	case "round_robin":
		if args.Concurrent > 1 {
			return nil, errors.New("round_robin requires concurrent <= 1")
		}
	default:
		return nil, errors.New("strategy must be race or round_robin")
	}
	health, err := args.HealthCheck.validate()
	if err != nil {
		return nil, err
	}
	if opt.Logger == nil {
		opt.Logger = zap.NewNop()
	}

	f := &Forward{
		args:         args,
		metricsTag:   opt.MetricsTag,
		logger:       opt.Logger,
		tag2Upstream: make(map[string]*upstreamWrapper),
	}

	applyGlobal := func(c *UpstreamConfig) {
		utils.SetDefaultString(&c.Socks5, args.Socks5)
		utils.SetDefaultUnsignNum(&c.SoMark, args.SoMark)
		utils.SetDefaultString(&c.BindToDevice, args.BindToDevice)
		utils.SetDefaultString(&c.Bootstrap, args.Bootstrap)
		utils.SetDefaultUnsignNum(&c.BootstrapVer, args.BootstrapVer)
	}

	for i, c := range args.Upstreams {
		if len(c.Addr) == 0 {
			return nil, fmt.Errorf("#%d upstream invalid args, addr is required", i)
		}
		applyGlobal(&c)

		uw := newWrapper(i, c, opt.MetricsTag)
		uOpt := upstream.Opt{
			DialAddr:       c.DialAddr,
			DialAddrs:      c.DialAddrs,
			Socks5:         c.Socks5,
			SoMark:         c.SoMark,
			BindToDevice:   c.BindToDevice,
			IdleTimeout:    time.Duration(c.IdleTimeout) * time.Second,
			EnablePipeline: c.EnablePipeline,
			EnableHTTP3:    c.EnableHTTP3,
			Bootstrap:      c.Bootstrap,
			BootstrapVer:   c.BootstrapVer,
			TLSConfig: &tls.Config{
				InsecureSkipVerify: c.InsecureSkipVerify,
				ClientSessionCache: tls.NewLRUClientSessionCache(4),
			},
			Logger:        opt.Logger.With(zap.Int("upstream_index", i), zap.String("upstream_tag", c.Tag)),
			EventObserver: uw,
		}

		if checkOnly {
			if err := upstream.CheckAddress(c.Addr, uOpt); err != nil {
				return nil, fmt.Errorf("invalid upstream #%d: %w", i, err)
			}
		} else {
			u, err := upstream.NewUpstream(c.Addr, uOpt)
			if err != nil {
				_ = f.Close()
				return nil, fmt.Errorf("failed to init upstream #%d: %w", i, err)
			}
			uw.u = u
			f.us = append(f.us, uw)
		}

		if len(c.Tag) > 0 {
			if _, dup := f.tag2Upstream[c.Tag]; dup {
				_ = f.Close()
				return nil, fmt.Errorf("duplicated upstream tag %s", c.Tag)
			}
			f.tag2Upstream[c.Tag] = uw
		}
	}

	if !checkOnly {
		f.health = startHealthMonitor(health, f.us)
	}
	return f, nil
}

func (f *Forward) RegisterMetricsTo(r prometheus.Registerer) error {
	for _, wu := range f.us {
		// Only register metrics for upstream that has a tag.
		if len(wu.cfg.Tag) == 0 {
			continue
		}
		if err := wu.registerMetricsTo(r); err != nil {
			return err
		}
	}
	return r.Register(prometheus.NewCounterFunc(prometheus.CounterOpts{
		Name: "all_failed_total", Help: "Forward queries ending without a valid response, excluding cancellations.",
		ConstLabels: prometheus.Labels{"tag": f.metricsTag},
	}, func() float64 { return float64(f.failed.Load()) }))
}

func (f *Forward) Exec(ctx context.Context, qCtx *query_context.Context) error {
	return f.exchange(ctx, qCtx, f.us, &f.next)
}

// QuickConfigureExec format: [upstream_tag]...
func (f *Forward) QuickConfigureExec(args string) (any, error) {
	var us []*upstreamWrapper
	if len(args) == 0 { // No args, use all upstreams.
		us = f.us
	} else { // Pick up upstreams by tags.
		for _, tag := range strings.Fields(args) {
			u := f.tag2Upstream[tag]
			if u == nil {
				return nil, fmt.Errorf("cannot find upstream by tag %s", tag)
			}
			if !slices.Contains(us, u) {
				us = append(us, u)
			}
		}
	}
	var next atomic.Uint64
	var execFunc sequence.ExecutableFunc = func(ctx context.Context, qCtx *query_context.Context) error {
		return f.exchange(ctx, qCtx, us, &next)
	}
	return execFunc, nil
}

func (f *Forward) Close() error {
	f.health.close()
	for _, u := range f.us {
		_ = u.Close()
	}
	return nil
}

func quickSetup(bq sequence.BQ, s string) (any, error) {
	return NewForward(ParseArgs(s), Opts{Logger: bq.L()})
}

// ParseArgs parses an inline forward action.
func ParseArgs(s string) *Args {
	args := new(Args)
	args.Concurrent = maxConcurrentQueries
	seen := make(map[string]bool)
	for _, u := range strings.Fields(s) {
		if seen[u] {
			continue
		}
		seen[u] = true
		args.Upstreams = append(args.Upstreams, UpstreamConfig{Addr: u})
	}
	return args
}

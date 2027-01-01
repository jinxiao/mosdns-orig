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

package coremain

import (
	"bytes"
	"errors"
	"fmt"
	"github.com/IrineSistiana/mosdns/v5/mlog"
	"github.com/IrineSistiana/mosdns/v5/pkg/safe_close"
	"github.com/IrineSistiana/mosdns/v5/pkg/status"
	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.uber.org/zap"
	"io"
	"net/http"
	"net/http/pprof"
)

type Mosdns struct {
	logger *zap.Logger // non-nil logger.

	// Plugins
	plugins map[string]any
	status  *status.Service

	httpMux    *chi.Mux
	metricsReg *prometheus.Registry
	sc         *safe_close.SafeClose
}

// NewMosdns initializes a mosdns instance and its plugins.
func NewMosdns(cfg *Config) (*Mosdns, error) {
	return newMosdns(cfg, "", "")
}

func newMosdns(cfg *Config, dir, fileUsed string) (*Mosdns, error) {
	lg, err := mlog.NewLogger(cfg.Log)
	if err != nil {
		return nil, fmt.Errorf("failed to init logger: %w", err)
	}

	if dir != "" {
		lg.Info("working directory changed", zap.String("path", dir))
	}
	if fileUsed != "" {
		lg.Info("main config loaded", zap.String("file", fileUsed))
	}

	// Registration completes before the shutdown handler can finish.
	// Startup errors go back to the caller and may contain config values.
	started := false
	m := &Mosdns{
		logger:     lg,
		plugins:    make(map[string]any),
		httpMux:    chi.NewRouter(),
		metricsReg: newMetricsReg(),
		sc: safe_close.NewWithCleanup(func(cause error) error {
			if started && cause != nil {
				lg.Error("server exited", zap.Error(cause))
			}
			return mlog.Close(lg)
		}),
	}
	// This must be called after m.httpMux and m.metricsReg been set.
	m.initHttpMux()

	if cfg.API.statusEnabled() {
		m.status = status.NewWithDetails(cfg.API.StatusDetails)
	}

	// Load plugins.

	// A listener can fail while later plugins are still registering. Wait
	// for registration to finish before iterating the map and closing logs.
	registered := make(chan struct{})
	m.sc.Attach(func(done func(), closeSignal <-chan struct{}) {
		defer done()
		<-closeSignal
		<-registered
		m.logger.Info("starting shutdown sequences")
		for tag, p := range m.plugins {
			if closer, ok := p.(io.Closer); ok {
				m.logger.Info("closing plugin", zap.String("tag", tag))
				_ = closer.Close()
			}
		}
		m.logger.Info("all plugins were closed")
	})

	err = m.loadPresetPlugins()
	if err == nil {
		err = m.loadPluginsFromCfg(cfg, 0, nil)
	}
	if err != nil {
		close(registered)
		m.sc.SendCloseSignal(err)
		shutdownErr := m.sc.WaitClosed()
		if errors.Is(shutdownErr, err) {
			return nil, shutdownErr
		}
		return nil, errors.Join(err, shutdownErr)
	}
	started = true
	defer close(registered)
	m.logger.Info("all plugins are loaded")
	// Finish registering plugin routes and diagnostic entries before serving.
	if m.status != nil {
		m.status.Mount(m.httpMux)
	}
	// Start http api server
	if httpAddr := cfg.API.HTTP; len(httpAddr) > 0 {
		httpServer := &http.Server{
			Addr:    httpAddr,
			Handler: m.httpMux,
		}
		m.sc.Attach(func(done func(), closeSignal <-chan struct{}) {
			defer done()
			errChan := make(chan error, 1)
			go func() {
				m.logger.Info("starting api http server", zap.String("addr", httpAddr))
				errChan <- httpServer.ListenAndServe()
			}()
			select {
			case err := <-errChan:
				m.sc.SendCloseSignal(err)
			case <-closeSignal:
				_ = httpServer.Close()
			}
		})
	}

	return m, nil
}

// NewTestMosdnsWithPlugins returns a mosdns instance for testing.
func NewTestMosdnsWithPlugins(p map[string]any) *Mosdns {
	return &Mosdns{
		logger:     mlog.Nop(),
		httpMux:    chi.NewRouter(),
		plugins:    p,
		metricsReg: newMetricsReg(),
		sc:         safe_close.NewSafeClose(),
	}
}

func (m *Mosdns) GetSafeClose() *safe_close.SafeClose {
	return m.sc
}

// CloseWithErr is a shortcut for m.sc.SendCloseSignal
func (m *Mosdns) CloseWithErr(err error) {
	m.sc.SendCloseSignal(err)
}

// Logger returns a non-nil logger.
func (m *Mosdns) Logger() *zap.Logger {
	return m.logger
}

// Status is nil when the status page is disabled or during offline checks.
func (m *Mosdns) Status() *status.Service { return m.status }

// GetPlugin returns a plugin.
func (m *Mosdns) GetPlugin(tag string) any {
	return m.plugins[tag]
}

// GetMetricsReg returns a prometheus.Registerer with a prefix of "mosdns_"
func (m *Mosdns) GetMetricsReg() prometheus.Registerer {
	return prometheus.WrapRegistererWithPrefix("mosdns_", m.metricsReg)
}

func (m *Mosdns) GetAPIRouter() *chi.Mux {
	return m.httpMux
}

func (m *Mosdns) RegPluginAPI(tag string, mux *chi.Mux) {
	m.httpMux.Mount("/plugins/"+tag, mux)
}

var buildVersion = "dev/unknown"

// SetBuildVersion records the build version exposed in Prometheus metrics.
func SetBuildVersion(v string) {
	if v != "" {
		buildVersion = v
	}
}

func newMetricsReg() *prometheus.Registry {
	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	reg.MustRegister(collectors.NewGoCollector())
	buildInfo := prometheus.NewGauge(prometheus.GaugeOpts{
		Name:        "mosdns_build_info",
		Help:        "Build version information for mosdns",
		ConstLabels: prometheus.Labels{"version": buildVersion},
	})
	buildInfo.Set(1)
	reg.MustRegister(buildInfo)
	return reg
}

// initHttpMux initializes api entries. It MUST be called after m.metricsReg being initialized.
func (m *Mosdns) initHttpMux() {
	// Register metrics.
	m.httpMux.Method(http.MethodGet, "/metrics", promhttp.HandlerFor(m.metricsReg, promhttp.HandlerOpts{}))

	// Register pprof.
	m.httpMux.Route("/debug/pprof", func(r chi.Router) {
		r.Get("/*", pprof.Index)
		r.Get("/cmdline", pprof.Cmdline)
		r.Get("/profile", pprof.Profile)
		r.Get("/symbol", pprof.Symbol)
		r.Get("/trace", pprof.Trace)
	})

	// A helper page for invalid request.
	invalidApiReqHelper := func(w http.ResponseWriter, req *http.Request) {
		b := new(bytes.Buffer)
		_, _ = fmt.Fprintf(b, "Invalid request %s %s\n\n", req.Method, req.RequestURI)
		b.WriteString("Available api urls:\n")
		_ = chi.Walk(m.httpMux, func(method string, route string, handler http.Handler, middlewares ...func(http.Handler) http.Handler) error {
			b.WriteString(method)
			b.WriteByte(' ')
			b.WriteString(route)
			b.WriteByte('\n')
			return nil
		})
		_, _ = w.Write(b.Bytes())
	}
	m.httpMux.NotFound(invalidApiReqHelper)
	m.httpMux.MethodNotAllowed(invalidApiReqHelper)
}

func (m *Mosdns) loadPresetPlugins() error {
	for tag, f := range LoadNewPersetPluginFuncs() {
		p, err := f(NewBP(tag, m))
		if err != nil {
			return fmt.Errorf("failed to init preset plugin %s, %w", tag, err)
		}
		m.plugins[tag] = p
	}
	return nil
}

// CheckConfig uses startup's decoder and plugin order, with a caller-provided
// offline checker in place of plugin initialization. No services are started.
func CheckConfig(filePath string, check NewPluginFunc) error {
	if check == nil {
		return errors.New("missing plugin checker")
	}
	cfg, path, err := loadConfig(filePath)
	if err != nil {
		if path == "" {
			return err
		}
		return fmt.Errorf("%s: %w", path, err)
	}
	if err := cfg.Log.Validate(); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	m := &Mosdns{logger: mlog.Nop(), plugins: make(map[string]any), metricsReg: newMetricsReg()}
	if err := m.loadPresetPlugins(); err != nil {
		return err
	}
	if err := m.loadPluginsFromCfg(cfg, 0, check); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// loadPluginsFromCfg loads plugins from this config. It follows include first.
func (m *Mosdns) loadPluginsFromCfg(cfg *Config, includeDepth int, check NewPluginFunc) error {
	const maxIncludeDepth = 8
	if includeDepth > maxIncludeDepth {
		return errors.New("maximum include depth reached")
	}
	includeDepth++

	// Follow include first.
	for _, s := range cfg.Include {
		subCfg, path, err := loadConfig(s)
		if err != nil {
			return fmt.Errorf("failed to read config from %s, %w", s, err)
		}
		m.logger.Info("load config", zap.String("file", path))
		if err := m.loadPluginsFromCfg(subCfg, includeDepth, check); err != nil {
			return fmt.Errorf("failed to load config from %s, %w", s, err)
		}
	}

	for i, pc := range cfg.Plugins {
		if err := m.newPlugin(pc, check); err != nil {
			return fmt.Errorf("failed to init plugin #%d %s, %w", i, pc.Tag, err)
		}
	}
	return nil
}

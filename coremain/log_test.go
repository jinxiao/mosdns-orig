package coremain

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/IrineSistiana/mosdns/v5/mlog"
	"github.com/stretchr/testify/require"
)

func TestLogOptions(t *testing.T) {
	t.Chdir(t.TempDir())
	check := func(*BP, any) (any, error) { t.Fatal("unexpected plugin"); return nil, nil }
	for _, tc := range []struct{ log, want string }{
		{"file: out.log, rotation: {enabled: true, max_size: 1, max_backups: 2, compress: true}, buffer: {enabled: true, size: 32, flush_interval: 250ms}, sampling: {enabled: true, initial: 2, thereafter: 5}", ""},
		{"file: stdout, rotation: {enabled: true}", "log.file"},
		{"buffer: {enabled: true}", "log.file"},
		{"file: out.log, rotation: {enabled: true, max_size: -1}", "log.rotation"},
		{"file: out.log, rotation: {max_age: -1}", "log.rotation"},
		{"file: out.log, rotation: {max_backups: -1}", "log.rotation"},
		{"file: out.log, buffer: {enabled: true, size: 65537}", "log.buffer"},
		{"file: out.log, buffer: {enabled: true, flush_interval: -1s}", "log.buffer"},
		{"file: out.log, buffer: {enabled: true, flush_interval: invalid}", "flush_interval"},
		{"file: out.log, rotation: {enabled: true, max_size: 1}, buffer: {enabled: true, size: 1025}", "log.buffer.size"},
		{"sampling: {enabled: true, thereafter: -1}", "log.sampling"},
		{"rotation: {typo: true}", "typo"},
		{"file: out.log, format: text", "log.format"},
	} {
		require.NoError(t, os.WriteFile("config.yaml", []byte("log: {"+tc.log+"}\n"), 0600))
		err := CheckConfig("config.yaml", check)
		if tc.want != "" {
			require.ErrorContains(t, err, tc.want, tc.log)
		} else {
			require.NoError(t, err)
			cfg, _, err := loadConfig("config.yaml")
			require.NoError(t, err)
			require.Equal(t, 250*time.Millisecond, cfg.Log.Buffer.FlushInterval)
			require.Equal(t, 2, cfg.Log.Sampling.Initial)
		}
		require.NoFileExists(t, "out.log")
	}
}

func TestLoggerShutdown(t *testing.T) {
	for _, failed := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "test.log")
		cfg := &Config{Log: mlog.LogConfig{File: path, Buffer: mlog.BufferConfig{Enabled: true, FlushInterval: time.Hour}}}
		if failed {
			cfg.Plugins = []PluginConfig{{Type: "missing"}}
		}
		m, err := NewMosdns(cfg)
		if failed {
			require.ErrorContains(t, err, "missing")
		} else {
			require.NoError(t, err)
			m.Logger().Info("before shutdown")
			cause := errors.New("stop")
			m.CloseWithErr(cause)
			require.ErrorIs(t, m.GetSafeClose().WaitClosed(), cause)
			require.ErrorIs(t, m.Logger().Sync(), os.ErrClosed)
		}
		content, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Contains(t, string(content), "all plugins were closed")
		if !failed {
			require.Contains(t, string(content), "before shutdown")
			require.Contains(t, string(content), "server exited error=stop")
		}
	}
}

func TestLogFormat(t *testing.T) {
	for _, tc := range []struct{ config, want string }{
		{"", "pretty"},
		{"production: false", "console"},
		{"production: true", "json"},
		{"format: pretty, production: true", "pretty"},
		{"format: console, production: true", "console"},
		{"format: json, production: false", "json"},
	} {
		t.Run(tc.config, func(t *testing.T) {
			t.Chdir(t.TempDir())
			require.NoError(t, os.WriteFile("config.yaml", []byte("log: {file: out.log, "+tc.config+"}\n"), 0600))
			m, err := NewServer(&serverFlags{c: "config.yaml"})
			require.NoError(t, err)
			m.CloseWithErr(nil)
			require.NoError(t, m.GetSafeClose().WaitClosed())
			data, err := os.ReadFile("out.log")
			require.NoError(t, err)
			require.NotContains(t, string(data), "server exited")
			switch tc.want {
			case "pretty":
				require.Contains(t, string(data), "[INFO] main config loaded file=config.yaml")
			case "console":
				require.Contains(t, string(data), "\tINFO\tmain config loaded\t")
			case "json":
				require.Contains(t, string(data), `"msg":"main config loaded"`)
			}
		})
	}
}

func TestAPIListenErrorFlushedBeforeClose(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	path := filepath.Join(t.TempDir(), "server.log")
	m, err := NewMosdns(&Config{
		API: APIConfig{HTTP: listener.Addr().String()},
		Log: mlog.LogConfig{File: path, Level: "error", Buffer: mlog.BufferConfig{Enabled: true, FlushInterval: time.Hour}},
	})
	require.NoError(t, err)
	t.Cleanup(func() { m.CloseWithErr(nil) })
	select {
	case <-m.GetSafeClose().ReceiveCloseSignal():
	case <-time.After(5 * time.Second):
		t.Fatal("API listener did not report a bind failure")
	}
	err = m.GetSafeClose().WaitClosed()
	require.ErrorContains(t, err, listener.Addr().String())
	cause := err.Error()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(data), "[ERROR] server exited")
	require.Contains(t, string(data), cause)
}

func TestSamplingCountsKeepDefault(t *testing.T) {
	for _, tc := range []struct {
		options string
		want    int
	}{
		{"initial: 2, thereafter: 5", 4},
		{"enabled: false, initial: 2, thereafter: 5", 12},
	} {
		t.Run(tc.options, func(t *testing.T) {
			t.Chdir(t.TempDir())
			cfg := "log: {file: out.log, sampling: {" + tc.options + "}}\n"
			require.NoError(t, os.WriteFile("config.yaml", []byte(cfg), 0600))
			m, err := NewServer(&serverFlags{c: "config.yaml"})
			require.NoError(t, err)
			for range 12 {
				m.Logger().Warn("repeated warning")
			}
			m.CloseWithErr(nil)
			require.NoError(t, m.GetSafeClose().WaitClosed())
			data, err := os.ReadFile("out.log")
			require.NoError(t, err)
			require.Equal(t, tc.want, strings.Count(string(data), "repeated warning"))
		})
	}
}

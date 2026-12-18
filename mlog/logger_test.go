package mlog

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

func TestSampling(t *testing.T) {
	for _, tc := range []struct {
		name   string
		config *SamplingConfig
		want   int
	}{
		{"default", nil, 10}, {"disabled", &SamplingConfig{}, 12}, {"custom", &SamplingConfig{Enabled: true, Initial: 2, Thereafter: 5}, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "test.log")
			l, err := NewLogger(LogConfig{File: path, Production: true, Sampling: tc.config})
			require.NoError(t, err)
			child := l.Named("forward").With(zap.Int("upstream_index", 1))
			for i := range 12 {
				child.Warn("repeat", zap.Int("id", i))
				child.Error("repeat", zap.Int("id", i))
				child.Info("repeat", zap.Int("id", i))
			}
			child.Warn("different")
			require.NoError(t, Close(l))
			require.NoError(t, Close(l))
			data, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, tc.want+1, bytes.Count(data, []byte(`"level":"warn"`)))
			require.Equal(t, tc.want, bytes.Count(data, []byte(`"level":"error"`)))
			require.Equal(t, 12, bytes.Count(data, []byte(`"level":"info"`)))
			require.Equal(t, 13+2*tc.want, bytes.Count(data, []byte(`"upstream_index":1`)))
		})
	}
}

func TestBufferFlush(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.log")
	l, err := NewLogger(LogConfig{File: path, Buffer: BufferConfig{Enabled: true, FlushInterval: 10 * time.Millisecond}})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, Close(l)) })
	l.Info("tick")
	require.Eventually(t, func() bool { v, err := os.ReadFile(path); return err == nil && bytes.Contains(v, []byte("tick")) }, 2*time.Second, time.Millisecond)
	l.Info("manual")
	require.NoError(t, l.Sync())
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(data), "manual")
	l.Info("shutdown")
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if err := Close(l); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	data, err = os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(data), "shutdown")
	require.ErrorIs(t, l.Sync(), os.ErrClosed)
}

type slowSink struct {
	zapcore.WriteSyncer
	started, release chan struct{}
	once             sync.Once
}

func (s *slowSink) Write(p []byte) (int, error) {
	s.once.Do(func() { close(s.started); <-s.release })
	return s.WriteSyncer.Write(p)
}

func TestSlowSink(t *testing.T) {
	var dst bytes.Buffer
	s := &slowSink{WriteSyncer: zapcore.AddSync(&dst), started: make(chan struct{}), release: make(chan struct{})}
	b := newBatchWriter(s, BufferConfig{Size: 1, FlushInterval: time.Hour})
	record := bytes.Repeat([]byte("a"), 1024)
	_, err := b.Write(record)
	require.NoError(t, err)
	select {
	case <-s.started:
	case <-time.After(2 * time.Second):
		t.Fatal("no background write")
	}
	record[0] = 'b'
	// A slow first batch must not stall a producer while the second has space.
	written := make(chan error, 1)
	go func() { _, err := b.Write(record); written <- err }()
	select {
	case err := <-written:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		close(s.release)
		t.Fatal("blocked on disk")
	}
	close(s.release)
	require.NoError(t, b.Stop())
	require.Equal(t, append(bytes.Repeat([]byte("a"), 1024), record...), dst.Bytes())
}

type failedSink struct{ err error }

func (f failedSink) Write([]byte) (int, error) { return 0, f.err }
func (f failedSink) Sync() error               { return nil }

func TestAsyncWriteError(t *testing.T) {
	failure := errors.New("disk full")
	b := newBatchWriter(failedSink{failure}, BufferConfig{Size: 1, FlushInterval: time.Hour})
	_, err := b.Write([]byte("log"))
	require.NoError(t, err)
	require.ErrorIs(t, b.Stop(), failure)
}

func TestLogOutputPath(t *testing.T) {
	for _, raw := range []string{"file:/var/log/dns%20server.log", "file:///var/log/dns%20server.log", "file://localhost/var/log/dns%20server.log"} {
		cfg := LogConfig{File: raw, Rotation: RotationConfig{Enabled: true}}
		require.NoError(t, cfg.Validate())
		path, custom, err := cfg.outputPath()
		require.NoError(t, err)
		require.False(t, custom)
		require.Equal(t, "/var/log/dns server.log", path)
	}
	for _, raw := range []string{"file://remote/tmp/dns", "file:/tmp/dns?x", "file:/tmp/dns#fragment", "file://user@localhost/tmp/log", "file:", "custom:sink"} {
		cfg := LogConfig{File: raw, Buffer: BufferConfig{Enabled: true}}
		require.ErrorContains(t, cfg.Validate(), "log.file")
		_, err := NewLogger(cfg)
		require.ErrorContains(t, err, "log.file")
	}
}

func TestFileURLLogging(t *testing.T) {
	if os.DevNull != "/dev/null" {
		t.Skip("requires Unix file paths")
	}
	for _, rotate := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "server log")
		logger, err := NewLogger(LogConfig{
			File:     "file:" + strings.ReplaceAll(path, " ", "%20"),
			Rotation: RotationConfig{Enabled: rotate},
		})
		require.NoError(t, err)
		logger.Info("via file URL")
		require.NoError(t, Close(logger))
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Contains(t, string(data), "via file URL")
	}
	logger, err := NewLogger(LogConfig{File: "file:///dev/null"})
	require.NoError(t, err)
	logger.Info("discarded")
	require.NoError(t, Close(logger))
}

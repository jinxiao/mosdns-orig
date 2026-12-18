package mlog

import (
	"bytes"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

func TestPrettyQuery(t *testing.T) {
	enc := newPrettyEncoder()
	enc.AddUint32("uqid", 3)
	entry := zapcore.Entry{Time: time.Date(2026, 12, 1, 1, 2, 3, 456000000, time.UTC),
		Level: zap.InfoLevel, LoggerName: "main.r0", Message: "query summary"}
	line, err := enc.EncodeEntry(entry, []zap.Field{
		zap.Inline(zapcore.ObjectMarshalerFunc(func(e zapcore.ObjectEncoder) error {
			e.AddString("client", "::1")
			e.AddString("qname", "example.test.")
			e.AddUint16("qtype", 28)
			e.AddUint16("qclass", 1)
			e.AddInt("rcode", 3)
			e.AddDuration("elapsed", 12350*time.Microsecond)
			return nil
		})),
	})
	require.NoError(t, err)
	defer line.Free()
	require.Equal(t, "2026-12-01 01:02:03.456 [INFO] [main.r0] query summary uqid=3 client=::1 domain=example.test. type=AAAA class=IN status=NXDOMAIN elapsed=12.35ms\n", line.String())
}

func TestPrettyFields(t *testing.T) {
	var out bytes.Buffer
	logger := zap.New(zapcore.NewCore(newPrettyEncoder(), zapcore.AddSync(&out), zap.DebugLevel))
	logger.Named("resolver").With(zap.String("upstream_tag", "primary")).Warn("upstream error",
		zap.Uint16("qtype", 65280), zap.Uint16("qclass", 65280), zap.Int("rcode", 4094),
		zap.Error(errors.New("connection refused")))
	require.Contains(t, out.String(), `[WARN] [resolver] upstream error upstream=primary type=65280 class=65280 status=4094 error="connection refused"`)
	out.Reset()
	logger.Named("name\n").Info("line\nbreak", zap.String("field\r", "\x1b[31m"),
		zap.String("tag", "a=b"), zap.String("empty", ""), zap.Strings("list", []string{"a", "b"}),
		zap.Object("nested", zapcore.ObjectMarshalerFunc(func(e zapcore.ObjectEncoder) error {
			e.AddBool("ok", true)
			return nil
		})), zap.Int("id", 5))
	require.Equal(t, 1, bytes.Count(out.Bytes(), []byte("\n")))
	require.Contains(t, out.String(), `["name\n"] "line\nbreak" "field\r"="\x1b[31m" tag="a=b" empty="" list=["a","b"] nested.ok=true id=5`)
}

func TestPrettyConcurrentContext(t *testing.T) {
	var out bytes.Buffer
	logger := zap.New(zapcore.NewCore(newPrettyEncoder(), zapcore.Lock(zapcore.AddSync(&out)), zap.InfoLevel))
	child := logger.With(zap.String("tag", "main"), zap.Namespace("request"))
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			child.Info("query", zap.Int("id", i))
			logger.Info("done", zap.Int("id", i))
		})
	}
	wg.Wait()
	require.Equal(t, 32, bytes.Count(out.Bytes(), []byte("query tag=main request.id=")))
	require.Equal(t, 32, bytes.Count(out.Bytes(), []byte("done id=")))
}

func TestInvalidFormat(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unused.log")
	_, err := NewLogger(LogConfig{Format: "text", File: path})
	require.ErrorContains(t, err, "log.format")
	require.NoFileExists(t, path)
}

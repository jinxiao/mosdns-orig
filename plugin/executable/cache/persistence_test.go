package cache

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

func TestCacheDownstreamError(t *testing.T) {
	for _, mode := range []string{"miss", "refresh"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := NewCache(&Args{LazyCacheTTL: 600}, Opts{})
				defer c.Close()
				q := testQuery()
				k := getMsgKey(q)
				if mode == "refresh" {
					c.saveResponse(k, testReply(q, 1))
					time.Sleep(61 * time.Second)
				}
				failed := false
				upstream := sequence.ExecutableFunc(func(_ context.Context, ctx *query_context.Context) error {
					if ctx.R() != nil {
						return nil
					}
					ctx.SetResponse(testReply(ctx.Q(), 2))
					failed = true
					return context.DeadlineExceeded
				})
				next := sequence.NewChainWalker([]*sequence.ChainNode{{E: upstream}}, nil)
				err := c.Exec(t.Context(), query_context.NewContext(q), next)
				synctest.Wait()
				require.True(t, failed)
				resp, stale := getRespFromCache(k, c.backend, true, expiredMsgTtl)
				if mode == "refresh" {
					require.NoError(t, err)
					require.True(t, stale, "failed refresh replaced the stale answer")
					require.Equal(t, byte(1), resp.Answer[0].(*dns.A).A.To4()[3])
				} else {
					require.ErrorIs(t, err, context.DeadlineExceeded)
					require.Nil(t, resp, "stored intermediate answer despite error")
				}
			})
		})
	}
}

func TestCacheCloseWaitsForDump(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.gz")
	synctest.Test(t, func(t *testing.T) {
		// Pause the periodic dump at its final log call, before returning to
		// the ticker loop. A shutdown dump must not overtake it.
		release := make(chan struct{})
		var dumps atomic.Int32
		logger := zap.New(zapcore.NewCore(zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig()),
			zapcore.AddSync(io.Discard), zap.InfoLevel), zap.Hooks(func(e zapcore.Entry) error {
			if e.Message == "cache dumped" && dumps.Add(1) == 1 {
				<-release
			}
			return nil
		}))
		c := NewCache(&Args{DumpFile: path, DumpInterval: 1}, Opts{Logger: logger})
		q := testQuery()
		k := getMsgKey(q)
		c.saveResponse(k, testReply(q, 1))
		c.updatedKey.Store(minimumChangesToDump)
		synctest.Wait()
		time.Sleep(time.Second)
		synctest.Wait()
		c.saveResponse(k, testReply(q, 2))
		done := make(chan error, 1)
		go func() { done <- c.Close() }()
		synctest.Wait()
		inFlight := dumps.Load()
		close(release)
		require.NoError(t, <-done)
		require.Equal(t, int32(1), inFlight, "shutdown dump ran while periodic dump was still active")
		require.NoError(t, c.Close())
		require.Equal(t, int32(2), dumps.Load())
		restored := NewCache(&Args{DumpFile: path}, Opts{})
		defer restored.Close()
		resp, _ := getRespFromCache(k, restored.backend, false, 0)
		require.NotNil(t, resp)
		require.Equal(t, byte(2), resp.Answer[0].(*dns.A).A.To4()[3])
	})
}

func TestCacheDumpLargeMessages(t *testing.T) {
	c := NewCache(&Args{Size: 4096}, Opts{})
	defer c.Close()
	const count = 32
	// Each DNS message is well below 64 KiB. Together they exceed 1 MiB
	// before reaching the entry count limit for a single dump block.
	chunks := make([]string, 160)
	for i := range chunks {
		chunks[i] = strings.Repeat("x", 250)
	}
	for i := range count {
		q := new(dns.Msg).SetQuestion(strconv.Itoa(i)+".test.", dns.TypeTXT)
		r := new(dns.Msg).SetReply(q)
		r.Answer = []dns.RR{&dns.TXT{
			Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 600},
			Txt: chunks,
		}}
		c.saveResponse(getMsgKey(q), r)
	}
	var buf bytes.Buffer
	written, err := c.writeDump(&buf)
	require.NoError(t, err)
	require.Equal(t, count, written)
	c.backend.Flush()
	read, err := c.readDump(&buf)
	require.NoError(t, err)
	require.Equal(t, count, read)
	require.Equal(t, count, c.backend.Len())
}

func BenchmarkCacheWriteDump(b *testing.B) {
	c := NewCache(&Args{Size: 8192}, Opts{})
	defer c.Close()
	for i := range 1024 {
		q := new(dns.Msg).SetQuestion(strconv.Itoa(i)+".test.", dns.TypeA)
		c.saveResponse(getMsgKey(q), testReply(q, 1))
	}
	b.ReportAllocs()
	for b.Loop() {
		if n, err := c.writeDump(io.Discard); err != nil || n != 1024 {
			b.Fatal(n, err)
		}
	}
}

func TestCacheDumpPreservesPreviousFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cache.gz")
	c := NewCache(&Args{DumpFile: path}, Opts{})
	defer c.Close()
	q := testQuery()
	c.saveResponse(getMsgKey(q), testReply(q, 1))
	require.NoError(t, c.dumpCache())
	want, err := os.ReadFile(path)
	require.NoError(t, err)
	// Force an unencodable entry. This also checks that a single entry
	// exceeding the reader limit cannot create a successful dump.
	bad := strings.Repeat("x", dumpMaximumBlockLength)
	c.saveResponse(bad, testReply(q, 2))
	require.ErrorContains(t, c.dumpCache(), "entry too large")
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, want, got)
	files, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, files, 1, "failed dump left a temporary file")
	c.backend.Flush()
}

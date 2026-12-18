package mlog

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestRotateLog(t *testing.T) {
	for _, compress := range []bool{false, true} {
		name := "plain"
		if compress {
			name = "gzip"
		}
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "mosdns.log")
			cfg := RotationConfig{MaxSize: 1, MaxBackups: 2, Compress: compress}
			require.NoError(t, os.WriteFile(path, []byte("existing"), 0600))
			log, closeLog, err := openRotatingFile(path, cfg)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, closeLog()) })

			// Fill the existing file exactly. Rotate multiple times immediately.
			packets := [][]byte{
				bytes.Repeat([]byte("a"), (1<<20)-len("existing")),
				bytes.Repeat([]byte("b"), 1<<20),
				bytes.Repeat([]byte("c"), 1<<20+1),
				[]byte("last"),
			}
			for _, p := range packets {
				n, err := log.Write(p)
				require.NoError(t, err)
				require.Equal(t, len(p), n)
			}
			require.NoError(t, log.Sync())
			require.NoError(t, closeLog())
			got, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, packets[3], got)
			backups, err := filepath.Glob(path + ".mosdns-*")
			require.NoError(t, err)
			require.Len(t, backups, 2)
			for i, backup := range backups {
				f, err := os.Open(backup)
				require.NoError(t, err)
				var input io.Reader = f
				if compress {
					require.Equal(t, ".gz", filepath.Ext(backup))
					z, err := gzip.NewReader(f)
					require.NoError(t, err)
					defer z.Close()
					input = z
				}
				got, err := io.ReadAll(input)
				require.NoError(t, err)
				require.NoError(t, f.Close())
				require.True(t, bytes.Equal(got, packets[i+1]), "backup %s was split or reordered", backup)
			}
		})
	}
}

func TestRotationPrunesOnlyOwnedBackups(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns.log")
	old := time.Now().UTC().AddDate(0, 0, -3).Format(backupTime)
	oldPath := path + ".mosdns-" + old
	keep := []string{oldPath + ".partial", path + ".mosdns-other.gz", path + ".1", path + "2.mosdns-" + old}
	for _, p := range append(keep, oldPath, oldPath+".gz") {
		require.NoError(t, os.WriteFile(p, []byte("keep"), 0600))
	}
	_, closeLog, err := openRotatingFile(path, RotationConfig{MaxSize: 1, MaxBackups: 10, MaxAge: 1})
	require.NoError(t, err)
	require.NoError(t, closeLog())
	require.NoFileExists(t, oldPath)
	require.NoFileExists(t, oldPath+".gz")
	for _, p := range keep {
		require.FileExists(t, p)
	}
}

func TestRotateInvalidTarget(t *testing.T) {
	_, _, err := openRotatingFile(t.TempDir(), RotationConfig{MaxSize: 1, MaxBackups: 1})
	require.Error(t, err)
}

func TestCompressPreservesOriginalOnFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "backup")
	require.NoError(t, os.WriteFile(path, []byte("original"), 0600))
	require.NoError(t, os.WriteFile(path+".gz", []byte("occupied"), 0600))
	require.Error(t, compressBackup(path))
	for p, want := range map[string]string{path: "original", path + ".gz": "occupied"} {
		got, err := os.ReadFile(p)
		require.NoError(t, err)
		require.Equal(t, want, string(got))
	}
}

func TestBufferedConcurrentRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns.log")
	logger, err := NewLogger(LogConfig{
		File: path, Production: true,
		Rotation: RotationConfig{Enabled: true, MaxSize: 1, MaxBackups: 4},
		Buffer:   BufferConfig{Enabled: true, Size: 32, FlushInterval: time.Millisecond},
	})
	require.NoError(t, err)
	const workers = 4
	const records = 512
	payload := string(bytes.Repeat([]byte("q"), 900))
	var wg sync.WaitGroup
	for worker := range workers {
		wg.Go(func() {
			for i := range records {
				logger.Info("query", zap.Int("id", worker*records+i), zap.String("data", payload))
			}
		})
	}
	wg.Wait()
	require.NoError(t, Close(logger))
	paths, err := filepath.Glob(path + ".mosdns-*")
	require.NoError(t, err)
	require.NotEmpty(t, paths)
	seen := make(map[int]bool)
	for _, name := range append(paths, path) {
		b, err := os.ReadFile(name)
		require.NoError(t, err)
		require.LessOrEqual(t, len(b), 1<<20)
		for _, line := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
			var row struct {
				ID   int
				Data string
			}
			require.NoError(t, json.Unmarshal(line, &row))
			require.Equal(t, payload, row.Data)
			require.False(t, seen[row.ID])
			seen[row.ID] = true
		}
	}
	require.Len(t, seen, workers*records)
}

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

func TestRotationInterruptedCompression(t *testing.T) {
	for _, suffix := range []string{".gz.tmp", ".gz"} {
		t.Run(suffix, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "dns.log")
			backup := path + ".mosdns-" + time.Now().UTC().Format(backupTime)
			require.NoError(t, os.WriteFile(backup, []byte("complete"), 0600))
			require.NoError(t, os.WriteFile(backup+suffix, []byte{0x1f, 0x8b}, 0600))
			// Startup must not count a partial gzip as the only retained backup.
			_, closeLog, err := openRotatingFile(path, RotationConfig{MaxSize: 1, MaxBackups: 1, Compress: true})
			require.NoError(t, err)
			require.NoError(t, closeLog())
			got, err := os.ReadFile(backup)
			require.NoError(t, err)
			require.Equal(t, "complete", string(got))
			require.NoFileExists(t, backup+suffix)
		})
	}
}

func TestRotationRejectsSymlinks(t *testing.T) {
	dir := t.TempDir()
	path, target := filepath.Join(dir, "dns.log"), filepath.Join(dir, "target")
	require.NoError(t, os.WriteFile(target, []byte("unchanged"), 0600))
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	_, _, err := openRotatingFile(path, RotationConfig{MaxSize: 1, MaxBackups: 1})
	require.Error(t, err)
	require.Error(t, compressBackup(path))
	require.NoFileExists(t, path+".gz")
	require.NoFileExists(t, path+".gz.tmp")
	data, err := os.ReadFile(target)
	require.NoError(t, err)
	require.Equal(t, "unchanged", string(data))
}

func TestRotationRejectsNonRegularFile(t *testing.T) {
	// Opening the null device succeeds, but the descriptor isn't a regular file.
	_, _, err := openRegular(os.DevNull, os.O_WRONLY)
	require.ErrorContains(t, err, "regular file")
}

func TestRotationRetriesFailedRename(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns.log")
	require.NoError(t, os.WriteFile(path, make([]byte, 1<<20), 0600))
	log, closeLog, err := openRotatingFile(path, RotationConfig{MaxSize: 1, MaxBackups: 1})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, closeLog()) })
	// Force a deterministic rename failure even under root.
	r := log.(*rotatingFile)
	r.last = time.Now().UTC().Add(time.Hour)
	backup := path + ".mosdns-" + r.last.Add(time.Nanosecond).Format(backupTime)
	require.NoError(t, os.Mkdir(backup, 0700))
	for range 3 {
		n, err := log.Write([]byte("blocked"))
		require.Error(t, err)
		require.Zero(t, n)
		info, err := os.Stat(path)
		require.NoError(t, err)
		require.Equal(t, int64(1<<20), info.Size())
	}
	require.NoError(t, os.Remove(backup))
	n, err := log.Write([]byte("recovered"))
	require.NoError(t, err)
	require.Equal(t, len("recovered"), n)
	require.NoError(t, closeLog())
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "recovered", string(data))
	info, err := os.Stat(backup)
	require.NoError(t, err)
	require.Equal(t, int64(1<<20), info.Size())
}

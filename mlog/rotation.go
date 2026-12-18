package mlog

import (
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// The timestamp sorts chronologically and distinguishes multiple rotations
// per second. Only regular files with this exact suffix belong to retention.
const backupTime = "20060102T150405.000000000Z"

type rotatingFile struct {
	path string
	cfg  RotationConfig
	file *os.File
	size int64
	last time.Time
}

// The enclosing log sink serializes calls. Only one process should own path.
func openRotatingFile(path string, cfg RotationConfig) (zapcore.WriteSyncer, func() error, error) {
	r := &rotatingFile{path: path, cfg: cfg}
	if err := r.open(); err != nil {
		return nil, nil, err
	}
	if err := r.prune(); err != nil {
		return nil, nil, errors.Join(err, r.close())
	}
	return r, r.close, nil
}

func (r *rotatingFile) open() error {
	if info, err := os.Lstat(r.path); err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("log rotation requires a regular file: %s", r.path)
	}
	f, err := os.OpenFile(r.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		return errors.Join(err, f.Close())
	}
	r.file, r.size = f, info.Size()
	return nil
}

func (r *rotatingFile) close() error {
	if r.file == nil {
		return nil
	}
	err := r.file.Close()
	r.file = nil
	return err
}

func (r *rotatingFile) Sync() error {
	if r.file == nil {
		return nil
	}
	return r.file.Sync()
}

func (r *rotatingFile) Write(p []byte) (int, error) {
	// Never split a log record or a buffered batch. A single oversized
	// write may exceed the limit, and the next write starts a new file.
	limit := int64(r.cfg.MaxSize) << 20
	if r.file != nil && r.size > 0 && int64(len(p)) > limit-r.size {
		if err := r.rotate(); err != nil {
			return 0, err
		}
	}
	if r.file == nil {
		if err := r.open(); err != nil {
			return 0, err
		}
	}
	n, err := r.file.Write(p)
	r.size += int64(n)
	return n, err
}

func (r *rotatingFile) rotate() error {
	info, err := r.file.Stat()
	if err != nil {
		return err
	}
	if err := r.close(); err != nil {
		return err
	}
	current, err := os.Lstat(r.path)
	if os.IsNotExist(err) || (err == nil && !os.SameFile(current, info)) {
		// The open file was moved externally. Leave its replacement alone.
		return nil
	}
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if !now.After(r.last) {
		now = r.last.Add(time.Nanosecond)
	}
	backup := r.path + ".mosdns-" + now.Format(backupTime)
	if err := os.Rename(r.path, backup); err != nil {
		return err
	}
	// Housekeeping failures must not prevent logging to the new file.
	if err := r.prune(); err != nil {
		L().Error("log retention failed", zap.Error(err))
	}
	if r.cfg.Compress {
		if err := compressBackup(backup); err != nil {
			L().Error("log compression failed", zap.Error(err))
		}
	}
	return nil
}

func (r *rotatingFile) prune() error {
	dir, name := filepath.Split(r.path)
	if dir == "" {
		dir = "." + string(filepath.Separator)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -r.cfg.MaxAge)
	kept := 0
	// ReadDir sorts by name. Walk newest first, including .gz backups
	// created before a change in the compression setting.
	for i := len(entries) - 1; i >= 0; i-- {
		entry := entries[i]
		suffix, ok := strings.CutPrefix(entry.Name(), name+".mosdns-")
		if !ok || !entry.Type().IsRegular() {
			continue
		}
		suffix = strings.TrimSuffix(suffix, ".gz")
		stamp, err := time.Parse(backupTime, suffix)
		if err != nil || suffix != stamp.Format(backupTime) {
			continue
		}
		if stamp.After(r.last) {
			r.last = stamp
		}
		if kept < r.cfg.MaxBackups && (r.cfg.MaxAge == 0 || stamp.After(cutoff)) {
			kept++
			continue
		}
		if err := os.Remove(dir + entry.Name()); err != nil {
			return err
		}
	}
	return nil
}

func compressBackup(path string) error {
	src, err := os.Open(path)
	if err != nil {
		return err
	}
	dst, err := os.OpenFile(path+".gz", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errors.Join(err, src.Close())
	}
	zw := gzip.NewWriter(dst)
	_, err = io.Copy(zw, src)
	if err := errors.Join(err, zw.Close(), dst.Close(), src.Close()); err != nil {
		// Keep the uncompressed original on every failure.
		return errors.Join(err, os.Remove(dst.Name()))
	}
	return os.Remove(path)
}

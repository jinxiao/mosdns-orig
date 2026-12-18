package mlog

import (
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sync"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// A plugin can still have requests in flight during shutdown. In particular,
// no write may reach a stopped buffer or reopen a closed rotating file.
type fileOutput struct {
	mu sync.Mutex
	ws zapcore.WriteSyncer
}

func (o *fileOutput) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.ws == nil {
		return 0, os.ErrClosed
	}
	return o.ws.Write(p)
}

func (o *fileOutput) Sync() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.ws == nil {
		return os.ErrClosed
	}
	return o.ws.Sync()
}

// Match Zap's distinction between native absolute paths (including Windows
// drive letters), file URLs and registered sinks. Validation never opens one.
func (lc LogConfig) outputPath() (path string, custom bool, err error) {
	path = lc.File
	if path != "" && !filepath.IsAbs(path) {
		u, err := url.Parse(path)
		if err != nil {
			return "", false, errors.New("invalid log.file URL")
		}
		if u.Scheme == "" || u.Scheme == "file" {
			if u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.Path == "" ||
				(u.Host != "" && u.Host != "localhost") {
				return "", false, errors.New("invalid local log.file URL")
			}
			path = u.Path
		} else {
			custom = true
		}
	}
	if (lc.Rotation.Enabled || lc.Buffer.Enabled) && (custom || path == "" || path == "stderr" || path == "stdout") {
		return "", false, errors.New("log.rotation and log.buffer require a local log.file path")
	}
	return path, custom, nil
}

func openOutput(lc LogConfig) (zapcore.WriteSyncer, func() error, error) {
	path, custom, err := lc.outputPath()
	if err != nil {
		return nil, nil, err
	}
	nopClose := func() error { return nil }
	switch path {
	case "", "stderr":
		return stderr, nopClose, nil
	case "stdout":
		return zapcore.Lock(os.Stdout), nopClose, nil
	}
	var ws zapcore.WriteSyncer
	var closeFile func() error
	if lc.Rotation.Enabled {
		ws, closeFile, err = openRotatingFile(path, lc.Rotation)
		if err != nil {
			return nil, nil, err
		}
	} else if !custom {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
		if err != nil {
			return nil, nil, err
		}
		ws = f
		closeFile = f.Close
		// Pipes and character devices (including /dev/null) cannot be fsynced.
		info, err := f.Stat()
		if err != nil {
			return nil, nil, errors.Join(err, f.Close())
		}
		if !info.Mode().IsRegular() {
			ws = zapcore.AddSync(struct{ io.Writer }{f})
		}
	} else {
		f, closeAll, err := zap.Open(path)
		if err != nil {
			return nil, nil, err
		}
		ws = f
		closeFile = func() error { closeAll(); return nil }
	}
	finish := ws.Sync
	if b := lc.Buffer; b.Enabled {
		buffered := newBatchWriter(ws, b)
		ws = buffered
		finish = buffered.Stop
	}
	out := &fileOutput{ws: ws}
	return out, func() error {
		out.mu.Lock()
		defer out.mu.Unlock()
		out.ws = nil
		return errors.Join(finish(), closeFile())
	}, nil
}

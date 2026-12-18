package mlog

import (
	"errors"
	"io"
	"sync"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// batchWriter is a Zap sink with one background writer and two bounded
// batches. fileOutput serializes producers and excludes writes during Stop.
// Only the worker touches the underlying sink (including rotation and gzip).
type batchWriter struct {
	out     zapcore.WriteSyncer
	size    int
	mu      sync.Mutex
	space   *sync.Cond
	pending []byte
	wake    chan struct{}
	syncReq chan chan error
	done    chan struct{}
}

func newBatchWriter(out zapcore.WriteSyncer, cfg BufferConfig) *batchWriter {
	b := &batchWriter{
		out: out, size: cfg.Size * 1024,
		wake: make(chan struct{}, 1), syncReq: make(chan chan error), done: make(chan struct{}),
	}
	b.pending = make([]byte, 0, b.size)
	b.space = sync.NewCond(&b.mu)
	go b.run(cfg.FlushInterval)
	return b
}

func (b *batchWriter) notify() {
	select {
	case b.wake <- struct{}{}:
	default:
	}
}

func (b *batchWriter) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	// Under sustained overload apply backpressure instead of dropping logs
	// or growing the queue. Keep even an oversized record in one piece.
	for len(b.pending) > 0 && len(p) > b.size-len(b.pending) {
		b.notify()
		b.space.Wait()
	}
	b.pending = append(b.pending, p...) // Zap reuses p as soon as Write returns.
	if len(b.pending) >= b.size/2 {
		b.notify()
	}
	return len(p), nil
}

func (b *batchWriter) Sync() error {
	result := make(chan error)
	b.syncReq <- result
	return <-result
}

func (b *batchWriter) Stop() error {
	err := b.Sync()
	close(b.syncReq)
	<-b.done
	return err
}

func (b *batchWriter) run(interval time.Duration) {
	defer close(b.done)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	spare := make([]byte, 0, b.size)
	var firstErr error
	for {
		var result chan error
		select {
		case <-ticker.C:
		case <-b.wake:
		case result = <-b.syncReq:
			if result == nil {
				return
			}
		}
		b.mu.Lock()
		data := b.pending
		b.pending = spare
		b.space.Signal()
		b.mu.Unlock()

		if len(data) > 0 {
			n, err := b.out.Write(data)
			if err == nil && n != len(data) {
				err = io.ErrShortWrite
			}
			if err != nil && firstErr == nil {
				firstErr = err
				L().Error("buffered log write failed", zap.Error(err))
			}
		}
		spare = data[:0]
		if cap(spare) > b.size {
			spare = make([]byte, 0, b.size)
		}
		if result != nil {
			result <- errors.Join(firstErr, b.out.Sync())
			firstErr = nil
		}
	}
}

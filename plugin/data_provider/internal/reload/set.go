// Package reload manages immutable rule snapshots shared by DNS matchers.
package reload

import (
	"errors"
	"math"
	"net/http"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/go-chi/chi/v5"
	"go.uber.org/zap"
)

type Set[T any] struct {
	current  atomic.Pointer[T]
	build    func() (*T, error)
	files    []string
	interval time.Duration
	manual   bool

	mu   sync.Mutex // Serializes the timer, API and shutdown, never taken by readers.
	last []os.FileInfo
	stop chan struct{}
	wg   sync.WaitGroup
}

// New performs the initial load without registering routes or starting a timer.
func New[T any](files []string, auto, manual bool, seconds int, build func() (*T, error)) (*Set[T], error) {
	if seconds < 0 || int64(seconds) > math.MaxInt64/int64(time.Second) {
		return nil, errors.New("invalid reload_interval in seconds")
	}
	s := &Set[T]{manual: manual, build: build, stop: make(chan struct{})}
	if auto || manual {
		for _, file := range files {
			if file != "" {
				s.files = append(s.files, file)
			}
		}
		if len(s.files) == 0 {
			return nil, errors.New("reload requires at least one rule file")
		}
	}
	if auto {
		if seconds == 0 {
			seconds = 60
		}
		s.interval = time.Duration(seconds) * time.Second
	}
	if err := s.load(true); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Set[T]) Current() *T { return s.current.Load() }

func (s *Set[T]) stat() ([]os.FileInfo, error) {
	var files []os.FileInfo
	for _, file := range s.files {
		fi, err := os.Stat(file)
		if err != nil {
			return nil, err
		}
		files = append(files, fi)
	}
	return files, nil
}

func sameFile(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

func (s *Set[T]) load(force bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.stop:
		return errors.New("rule set is closed")
	default:
	}

	before, err := s.stat()
	if err != nil {
		return err
	}
	if !force && slices.EqualFunc(s.last, before, sameFile) {
		return nil
	}
	next, err := s.build()
	if err != nil {
		return err
	}
	after, err := s.stat()
	if err != nil {
		return err
	}
	if !slices.EqualFunc(before, after, sameFile) {
		return errors.New("rule files changed while loading")
	}
	s.last = after
	s.current.Store(next)
	return nil
}

func (s *Set[T]) Start(bp *coremain.BP) {
	if s.manual {
		r := chi.NewRouter()
		r.Post("/reload", func(w http.ResponseWriter, req *http.Request) {
			if err := s.load(true); err != nil {
				bp.L().Warn("failed to reload rules", zap.Error(err))
				http.Error(w, "failed to reload rules", http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		})
		bp.RegAPI(r)
	}
	if s.interval > 0 {
		s.wg.Go(func() {
			ticker := time.NewTicker(s.interval)
			defer ticker.Stop()
			for {
				select {
				case <-s.stop:
					return
				case <-ticker.C:
					if err := s.load(false); err != nil {
						bp.L().Warn("failed to reload rules", zap.Error(err))
					}
				}
			}
		})
	}
}

func (s *Set[T]) Close() error {
	s.mu.Lock()
	select {
	case <-s.stop:
	default:
		close(s.stop)
	}
	s.mu.Unlock()
	s.wg.Wait()
	return nil
}

package safe_close

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
)

func TestCleanup(t *testing.T) {
	var finished, cleaned atomic.Bool
	cause, flush := errors.New("service"), errors.New("flush")
	s := NewWithCleanup(func(got error) error {
		if got != cause {
			t.Errorf("unexpected shutdown cause %v", got)
		}
		if !finished.Load() || cleaned.Swap(true) {
			t.Error("cleanup was early or repeated")
		}
		return flush
	})
	s.Attach(func(done func(), signal <-chan struct{}) { defer done(); <-signal; finished.Store(true) })
	s.SendCloseSignal(cause)
	s.SendCloseSignal(nil)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			err := s.WaitClosed()
			if !cleaned.Load() || !errors.Is(err, cause) || !errors.Is(err, flush) {
				t.Errorf("unexpected shutdown result %v", err)
			}
		})
	}
	wg.Wait()
}

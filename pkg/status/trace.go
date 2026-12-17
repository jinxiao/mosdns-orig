package status

import (
	"strings"
	"sync"

	"go.uber.org/zap/zapcore"
)

type event struct {
	Kind   string `json:"kind"`
	Plugin string `json:"plugin"`
	Index  int    `json:"index"`
	Result string `json:"result,omitempty"`
	Branch string `json:"branch,omitempty"`
	Tag    string `json:"tag,omitempty"`
}

// recorder consumes only allowlisted fields from this query's trace logger.
// Parallel branches may still write after the DNS response has been returned.
type recorder struct {
	mu        sync.Mutex
	events    []event
	truncated bool
	closed    bool
}

func (r *recorder) Enabled(l zapcore.Level) bool      { return l == zapcore.InfoLevel }
func (r *recorder) With([]zapcore.Field) zapcore.Core { return r }
func (r *recorder) Sync() error                       { return nil }
func (r *recorder) Check(e zapcore.Entry, c *zapcore.CheckedEntry) *zapcore.CheckedEntry {
	if r.Enabled(e.Level) {
		return c.AddCore(e, r)
	}
	return c
}
func (r *recorder) Write(e zapcore.Entry, fields []zapcore.Field) error {
	v := event{Kind: strings.TrimPrefix(e.Message, "trace ")}
	switch v.Kind {
	case "rule", "cache", "upstream", "selected", "fallback":
	default:
		return nil
	}
	for _, f := range fields {
		switch f.Key {
		case "sequence", "cache", "forward", "fallback":
			v.Plugin = f.String
		case "rule", "index":
			v.Index = int(f.Integer)
		case "result":
			v.Result = f.String
		case "tag":
			v.Tag = f.String
		case "branch":
			v.Branch = f.String
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.closed {
		if len(r.events) < 1024 {
			r.events = append(r.events, v)
		} else {
			r.truncated = true
		}
	}
	return nil
}

func (r *recorder) finish() ([]event, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	return r.events, r.truncated
}

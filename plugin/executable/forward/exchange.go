package fastforward

import (
	"context"
	"errors"
	"math/rand/v2"
	"sync/atomic"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/pkg/status"
	"github.com/IrineSistiana/mosdns/v5/pkg/upstream/transport"
	"github.com/miekg/dns"
	"go.uber.org/zap"
)

var (
	errAllFailed   = errors.New("all upstream servers failed")
	errUnavailable = errors.New("no healthy upstream available")
)

// Use a separate cursor for each configured subset. Skip ejected entries
// without giving their share of the rotation to the next healthy server.
func rotate(us []*upstreamWrapper, next *atomic.Uint64) int {
	if us[0].health == nil {
		return int((next.Add(1) - 1) % uint64(len(us)))
	}
	for {
		n := next.Load()
		for i := range us {
			idx := int((n + uint64(i)) % uint64(len(us)))
			if !us[idx].health.healthy() {
				continue
			}
			if next.CompareAndSwap(n, n+uint64(i)+1) {
				return idx
			}
			break
		}
		if next.Load() == n {
			return 0
		}
	}
}

// A round walks each configured entry at most once, even if the requested
// concurrency is greater than the number of eligible upstreams.
func pick(us []*upstreamWrapper, pos, width int, group *[maxConcurrentQueries]*upstreamWrapper) (int, int) {
	count := 0
	for range us {
		u := us[pos]
		pos = (pos + 1) % len(us)
		if !u.health.healthy() {
			continue
		}
		group[count] = u
		count++
		if count == width {
			break
		}
	}
	return pos, count
}

func (f *Forward) exchange(ctx context.Context, q *query_context.Context, us []*upstreamWrapper, next *atomic.Uint64) error {
	if len(us) == 0 {
		return errors.New("no upstream to exchange")
	}
	if err := context.Cause(ctx); err != nil {
		return err
	}

	budget := queryTimeout
	if f.args.Timeout > 0 {
		budget = time.Duration(f.args.Timeout) * time.Millisecond
	}
	deadline := time.Now().Add(budget)
	parentDeadline, ok := ctx.Deadline()
	if ok && parentDeadline.Before(deadline) {
		deadline = parentDeadline
	} else if f.args.Retries > 0 {
		// Bound cleanup between rounds by the same total budget.
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
		parentDeadline = deadline
	}

	wire, err := pool.PackBuffer(q.Q())
	if err != nil {
		return err
	}
	defer pool.ReleaseBuf(wire)
	if len(*wire) > dns.MaxMsgSize {
		return transport.ErrPayloadOverFlow
	}
	width := min(max(1, f.args.Concurrent), maxConcurrentQueries, len(us))
	pos := 0
	if len(us) > 1 {
		if f.args.Strategy == "round_robin" {
			pos = rotate(us, next)
		} else {
			pos = rand.IntN(len(us))
		}
	}

	for remaining := f.args.Retries + 1; remaining > 0; remaining-- {
		if ctx.Err() != nil {
			err = context.Cause(ctx)
			break
		}
		var group [maxConcurrentQueries]*upstreamWrapper
		var count int
		pos, count = pick(us, pos, width, &group)
		if count == 0 {
			if err == nil {
				err = errUnavailable
			}
			break
		}

		// Reserve time for later rounds, returning unused time on fast failure.
		until := deadline
		now := time.Now()
		if !now.Before(deadline) {
			err = context.DeadlineExceeded
			break
		}
		if remaining > 1 {
			until = now.Add(deadline.Sub(now) / time.Duration(remaining))
		}
		attempt := ctx
		var cancel context.CancelFunc
		// A single upstream can borrow its caller's deadline and buffer.
		if until != parentDeadline {
			attempt, cancel = context.WithDeadline(ctx, until)
		} else if count > 1 {
			attempt, cancel = context.WithCancel(ctx)
		}
		// An intermediate deadline cancels the workers, but before picking
		// the next group we need their socket retirement and health updates.
		// Winners and the overall deadline never wait for losing workers.
		stop := attempt
		if remaining > 1 {
			stop = ctx
		}
		answer := f.round(attempt, stop, q, wire, group[:count])
		if cancel != nil {
			cancel()
		}
		if ctx.Err() == context.Canceled {
			return context.Cause(ctx)
		}
		if answer.r != nil {
			f.selectResponse(q, answer)
			return nil
		}
		err = answer.err
	}
	if ctx.Err() != context.Canceled {
		f.failed.Add(1)
	}
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	return err
}

type result struct {
	u   *upstreamWrapper
	r   *dns.Msg
	err error
}

func (f *Forward) round(ctx, stop context.Context, q *query_context.Context, wire *[]byte, group []*upstreamWrapper) result {
	if trace := q.TraceLogger(); trace != nil {
		for _, u := range group {
			trace.Info("trace upstream", zap.String("forward", f.logger.Name()),
				zap.Int("index", u.idx), zap.String("tag", u.cfg.Tag))
		}
	}
	id, question := q.Id(), q.QQuestion()
	if len(group) == 1 {
		return f.ask(ctx, group[0], *wire, id, question)
	}
	// Never retain q or its pooled payload in a worker that may outlive Exec.
	// The buffered channel lets every worker finish even after a winner.
	results := make(chan result, len(group))
	for _, u := range group {
		payload := copyPayload(wire)
		go func() {
			defer pool.ReleaseBuf(payload)
			results <- f.ask(ctx, u, *payload, id, question)
		}()
	}
	fallback := result{err: context.DeadlineExceeded}
	for range group {
		select {
		case res := <-results:
			if res.err != nil {
				if res.err != context.DeadlineExceeded && fallback.r == nil {
					fallback.err = errAllFailed
				}
				continue
			}
			if res.r.Rcode == dns.RcodeSuccess || res.r.Rcode == dns.RcodeNameError {
				return res
			}
			fallback = res
		case <-stop.Done():
			if fallback.r != nil {
				return fallback
			}
			return result{err: context.Cause(stop)}
		}
	}
	return fallback
}

func (f *Forward) ask(ctx context.Context, u *upstreamWrapper, wire []byte, id uint32, question dns.Question) result {
	r, err := u.exchangeMsg(ctx, wire, question)
	if err != nil {
		if err != context.Canceled {
			if ce := f.logger.Check(zap.WarnLevel, "upstream error"); ce != nil {
				ce.Write(zap.Uint32("uqid", id), zap.String("qname", question.Name),
					zap.Uint16("qclass", question.Qclass), zap.Uint16("qtype", question.Qtype),
					zap.Int("upstream_index", u.idx), zap.String("upstream_tag", u.cfg.Tag),
					zap.String("error", transport.ErrorSummary(err)))
			}
		}
		if isTimeout(err) {
			return result{err: context.DeadlineExceeded}
		}
		return result{err: errAllFailed}
	}
	return result{u: u, r: r}
}

func (f *Forward) selectResponse(q *query_context.Context, res result) {
	q.SetResponse(res.r)
	if q.TrackResponseSource {
		endpoint := status.NewEndpoint(res.u.cfg.Tag, res.u.cfg.Addr)
		q.SetResponseSource(query_context.ResponseSource{
			Kind: "upstream", Plugin: f.logger.Name(), Tag: endpoint.Tag,
			Index: new(res.u.idx), Address: endpoint.Address,
		})
	}
	if trace := q.TraceLogger(); trace != nil {
		trace.Info("trace selected", zap.String("forward", f.logger.Name()),
			zap.Int("index", res.u.idx), zap.String("tag", res.u.cfg.Tag), zap.Int("rcode", res.r.Rcode))
	}
}

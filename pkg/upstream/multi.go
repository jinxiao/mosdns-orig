package upstream

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/upstream/transport"
)

// dialTargets leaves the legacy single IP / hostname path alone. Validate the
// entire list before opening sockets, both at startup and during config check.
func dialTargets(u *url.URL, opt Opt) ([]string, error) {
	targets := opt.DialAddrs
	if targets == nil {
		targets = []string{opt.DialAddr}
	} else if opt.DialAddr != "" {
		return nil, errors.New("dial_addr: cannot set both DialAddr and DialAddrs")
	}
	if len(targets) == 1 {
		targets = strings.Split(targets[0], ",")
		if len(targets) == 1 {
			return []string{tryTrimIpv6Brackets(targets[0])}, nil
		}
	}
	if len(targets) == 0 {
		return nil, errors.New("dial_addr must not be an empty list")
	}
	if u.Hostname() == "" {
		return nil, errors.New("missing upstream host")
	}
	if u.Port() != "" {
		if _, _, err := trySplitHostPort(u.Host); err != nil {
			return nil, err
		}
	}
	result := make([]string, 0, len(targets))
	seen := make(map[string]bool)
	for i, raw := range targets {
		addr := strings.TrimSpace(raw)
		if ip, err := netip.ParseAddr(tryTrimIpv6Brackets(addr)); err == nil {
			addr = ip.String()
			if u.Port() != "" {
				addr = net.JoinHostPort(ip.String(), u.Port())
			}
		} else if ap, err := netip.ParseAddrPort(addr); err == nil && ap.Port() != 0 {
			addr = ap.String()
		} else {
			return nil, fmt.Errorf("dial_addr[%d]: expected an IP or IP:port, got %q", i, raw)
		}
		if !seen[addr] {
			result = append(result, addr)
			seen[addr] = true
		}
	}
	return result, nil
}

// multiUpstream keeps separate connection pools but remains one logical
// upstream for forward's tag lookup, concurrency limits and metrics.
type multiUpstream struct {
	targets   []Upstream
	next      atomic.Uint64
	closed    atomic.Bool
	closeOnce sync.Once
	closeErr  error
}

func (m *multiUpstream) Close() error {
	m.closeOnce.Do(func() {
		m.closed.Store(true)
		for _, target := range m.targets {
			if err := target.Close(); err != nil {
				m.closeErr = errors.Join(m.closeErr, err)
			}
		}
	})
	return m.closeErr
}

func (m *multiUpstream) ExchangeContext(ctx context.Context, q []byte) (*[]byte, error) {
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		deadline, _ = ctx.Deadline()
	}
	n := len(m.targets)
	start := int((m.next.Add(1) - 1) % uint64(n))
	var failures []error
	for i := range n {
		if err := context.Cause(ctx); err != nil {
			return nil, err
		}
		if m.closed.Load() {
			return nil, transport.ErrClosedTransport
		}
		idx := (start + i) % n
		// Reserve a fair share for each remaining address. Fast failures
		// leave all unused time for the next one. Never extend the deadline.
		attempt := ctx
		var cancel context.CancelFunc
		if left := n - i; left > 1 {
			now := time.Now()
			attempt, cancel = context.WithDeadline(ctx, now.Add(deadline.Sub(now)/time.Duration(left)))
		}
		r, err := m.targets[idx].ExchangeContext(attempt, q)
		if cancel != nil {
			cancel()
		}
		// DNS errors such as NXDOMAIN are valid replies.
		if err == nil {
			return r, nil
		}
		failures = append(failures, fmt.Errorf("dial_addr[%d]: %w", idx, err))
	}
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	return nil, errors.Join(failures...)
}

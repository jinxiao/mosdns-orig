package cache

import (
	"bytes"
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/pkg/utils"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestNegativeTTL(t *testing.T) {
	for _, tc := range []struct {
		name     string
		settings map[string]any
		nx, fail int
	}{
		{"default", nil, 30, 5},
		{"custom", map[string]any{"nxdomain_ttl": 60, "servfail_ttl": 20}, 60, 20},
		{"disable NXDOMAIN", map[string]any{"nxdomain_ttl": 0}, 0, 5},
		{"disable SERVFAIL", map[string]any{"servfail_ttl": 0}, 30, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &Args{LazyCacheTTL: 3600}
			require.NoError(t, utils.WeakDecode(tc.settings, a))
			require.NoError(t, a.Validate())
			c := NewCache(a, Opts{})
			defer c.Close()
			for rcode, seconds := range map[int]int{dns.RcodeNameError: tc.nx, dns.RcodeServerFailure: tc.fail} {
				q := new(dns.Msg).SetQuestion(dns.RcodeToString[rcode]+".test.", dns.TypeA)
				k := getMsgKey(q)
				c.saveResponse(k, new(dns.Msg).SetRcode(q, rcode))
				entry, expiry, ok := c.backend.Get(key(k))
				if seconds == 0 {
					require.False(t, ok)
					continue
				}
				require.True(t, ok)
				require.Equal(t, time.Duration(seconds)*time.Second, expiry.Sub(entry.storedTime))
				require.Equal(t, entry.expirationTime, expiry, "negative answers must not be served stale")
			}
		})
	}
}

func TestNegativeTTLValidation(t *testing.T) {
	for _, a := range []*Args{{NXDomainTTL: new(-1)}, {ServfailTTL: new(-1)}, {ServfailTTL: new(301)}} {
		require.Error(t, a.Validate())
	}
}

func TestNegativeTTLRecovery(t *testing.T) {
	// Advance the test clock to expire the failure without a wall-clock delay.
	synctest.Test(t, func(t *testing.T) {
		c := NewCache(&Args{ServfailTTL: new(2), LazyCacheTTL: 600}, Opts{})
		defer c.Close()
		calls := 0
		upstream := sequence.ExecutableFunc(func(_ context.Context, q *query_context.Context) error {
			if q.R() != nil {
				return nil
			}
			calls++
			switch calls {
			case 1:
				return context.DeadlineExceeded
			case 2:
				q.SetResponse(new(dns.Msg).SetRcode(q.Q(), dns.RcodeServerFailure))
			default:
				r := new(dns.Msg).SetReply(q.Q())
				a, err := dns.NewRR("test. 120 IN A 192.0.2.1")
				require.NoError(t, err)
				r.Answer = []dns.RR{a}
				q.SetResponse(r)
			}
			return nil
		})
		query := func(rcode int) {
			q := query_context.NewContext(new(dns.Msg).SetQuestion("test.", dns.TypeA))
			err := c.Exec(t.Context(), q, sequence.NewChainWalker([]*sequence.ChainNode{{E: upstream}}, nil))
			if rcode < 0 {
				require.ErrorIs(t, err, context.DeadlineExceeded)
				require.Nil(t, q.R())
				return
			}
			require.NoError(t, err)
			require.Equal(t, rcode, q.R().Rcode)
		}
		query(-1)
		query(dns.RcodeServerFailure)
		time.Sleep(time.Second)
		query(dns.RcodeServerFailure)
		require.Equal(t, 2, calls)
		time.Sleep(2 * time.Second)
		query(dns.RcodeSuccess)
		query(dns.RcodeSuccess)
		require.Equal(t, 3, calls)
	})
}

func TestNegativeTTLRestore(t *testing.T) {
	c := NewCache(&Args{}, Opts{})
	defer c.Close()
	q := new(dns.Msg).SetQuestion("example.test.", dns.TypeA)
	c.saveResponse("nx", new(dns.Msg).SetRcode(q, dns.RcodeNameError))
	c.saveResponse("fail", new(dns.Msg).SetRcode(q, dns.RcodeServerFailure))
	var buf bytes.Buffer
	_, err := c.writeDump(&buf)
	require.NoError(t, err)
	restored := NewCache(&Args{NXDomainTTL: new(15), ServfailTTL: new(0)}, Opts{})
	defer restored.Close()
	_, err = restored.readDump(&buf)
	require.NoError(t, err)
	_, _, ok := restored.backend.Get("fail")
	require.False(t, ok)
	e, expiry, ok := restored.backend.Get("nx")
	require.True(t, ok)
	require.Equal(t, 15*time.Second, expiry.Sub(e.storedTime))
}

func TestNegativeTTLRestoreDefaults(t *testing.T) {
	c := NewCache(&Args{NXDomainTTL: new(3600), ServfailTTL: new(300)}, Opts{})
	defer c.Close()
	q := new(dns.Msg).SetQuestion("test.", dns.TypeA)
	for name, rcode := range map[string]int{"nx": dns.RcodeNameError, "sf": dns.RcodeServerFailure} {
		c.saveResponse(name, new(dns.Msg).SetRcode(q, rcode))
	}
	var buf bytes.Buffer
	_, err := c.writeDump(&buf)
	require.NoError(t, err)
	restored := NewCache(&Args{}, Opts{})
	defer restored.Close()
	_, err = restored.readDump(&buf)
	require.NoError(t, err)
	for k, ttl := range map[key]time.Duration{"nx": 30 * time.Second, "sf": 5 * time.Second} {
		e, expires, ok := restored.backend.Get(k)
		require.True(t, ok)
		require.Equal(t, ttl, expires.Sub(e.storedTime))
	}
}

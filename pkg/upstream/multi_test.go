package upstream

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
	"github.com/IrineSistiana/mosdns/v5/pkg/upstream/transport"
	"github.com/IrineSistiana/mosdns/v5/pkg/utils"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestDialTargets(t *testing.T) {
	u, err := url.Parse("https://dns.example:8443/dns-query")
	require.NoError(t, err)
	for _, tc := range []struct {
		opt  Opt
		want []string
	}{
		{Opt{}, []string{""}},
		{Opt{DialAddr: "example.org"}, []string{"example.org"}},
		{Opt{DialAddrs: []string{"192.0.2.1"}}, []string{"192.0.2.1"}},
		{Opt{DialAddr: "192.0.2.1, 2001:db8::1, [2001:db8::2]:443"}, []string{"192.0.2.1:8443", "[2001:db8::1]:8443", "[2001:db8::2]:443"}},
		{Opt{DialAddrs: []string{"[::1]", "::1", "127.0.0.1:443"}}, []string{"[::1]:8443", "127.0.0.1:443"}},
	} {
		got, err := dialTargets(u, tc.opt)
		require.NoError(t, err)
		require.Equal(t, tc.want, got)
	}
	for _, opt := range []Opt{
		{DialAddrs: []string{}},
		{DialAddr: "127.0.0.1,"},
		{DialAddr: "127.0.0.1,not-an-ip"},
		{DialAddr: "127.0.0.1,[::1]:0"},
		{DialAddr: "127.0.0.1,[::1]:65536"},
		{DialAddr: "127.0.0.1", DialAddrs: []string{"::1"}},
	} {
		require.ErrorContains(t, CheckAddress(u.String(), opt), "dial_addr")
		_, err := NewUpstream(u.String(), opt)
		require.ErrorContains(t, err, "dial_addr")
	}
	require.NoError(t, CheckAddress("udp://[2001:db8::1]", Opt{}))
}

func TestDialTargetsDefaultPort(t *testing.T) {
	for _, tc := range []struct{ scheme, port string }{
		{"https", "443"}, {"h3", "443"}, {"tls", "853"}, {"tls+pipeline", "853"},
		{"doq", "853"}, {"quic", "853"}, {"udp", "53"}, {"tcp", "53"},
	} {
		t.Run(tc.scheme, func(t *testing.T) {
			opt := Opt{DialAddrs: []string{"192.0.2.1", "192.0.2.1:" + tc.port, "2001:db8::1", "[2001:db8::1]:" + tc.port, "192.0.2.1:8443"}}
			u, err := parseServerURL(tc.scheme+"://resolver.test", &opt)
			require.NoError(t, err)
			targets, err := dialTargets(u, opt)
			require.NoError(t, err)
			require.Equal(t, []string{"192.0.2.1:" + tc.port, "[2001:db8::1]:" + tc.port, "192.0.2.1:8443"}, targets)
		})
	}
}

type testTarget struct {
	exchange func(context.Context) (*[]byte, error)
	closed   atomic.Int32
}

func (s *testTarget) Close() error { s.closed.Add(1); return nil }
func (s *testTarget) ExchangeContext(ctx context.Context, _ []byte) (*[]byte, error) {
	return s.exchange(ctx)
}

func TestMultiDeadline(t *testing.T) {
	q := new(dns.Msg).SetQuestion("example.test.", dns.TypeA)
	wire, err := q.Pack()
	require.NoError(t, err)
	synctest.Test(t, func(t *testing.T) {
		for _, timeout := range []time.Duration{time.Second, 0} {
			ctx := t.Context()
			budget := 5 * time.Second
			if timeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, timeout)
				defer cancel()
				budget = timeout
			}
			start := time.Now()
			calls := 0
			slow := &testTarget{exchange: func(ctx context.Context) (*[]byte, error) {
				calls++
				<-ctx.Done()
				require.Equal(t, time.Duration(calls)*budget/2, time.Since(start))
				return nil, ctx.Err()
			}}
			m := &multiUpstream{targets: []Upstream{slow, slow}}
			_, err := m.ExchangeContext(ctx, wire)
			require.ErrorIs(t, err, context.DeadlineExceeded)
			require.Equal(t, 2, calls)
			require.Equal(t, budget, time.Since(start))
		}
	})
}

func TestMultiCancellation(t *testing.T) {
	q := new(dns.Msg).SetQuestion("example.test.", dns.TypeA)
	wire, err := q.Pack()
	require.NoError(t, err)
	ctx, cancel := context.WithCancelCause(t.Context())
	cause := errors.New("stop query")
	first := &testTarget{exchange: func(ctx context.Context) (*[]byte, error) { cancel(cause); return nil, ctx.Err() }}
	second := &testTarget{exchange: func(ctx context.Context) (*[]byte, error) { t.Fatal("retried after cancellation"); return nil, nil }}
	m := &multiUpstream{targets: []Upstream{first, second}}
	_, err = m.ExchangeContext(ctx, wire)
	require.ErrorIs(t, err, cause)
	require.NoError(t, m.Close())
	require.NoError(t, m.Close())
	require.EqualValues(t, 1, first.closed.Load())
	require.EqualValues(t, 1, second.closed.Load())
	_, err = m.ExchangeContext(t.Context(), wire)
	require.ErrorIs(t, err, transport.ErrClosedTransport)
}

func TestMultiRoundRobin(t *testing.T) {
	q := new(dns.Msg).SetQuestion("example.test.", dns.TypeA)
	wire, err := q.Pack()
	require.NoError(t, err)
	var counts [3]atomic.Int32
	m := new(multiUpstream)
	for i := range counts {
		m.targets = append(m.targets, &testTarget{exchange: func(context.Context) (*[]byte, error) {
			counts[i].Add(1)
			return pool.PackBuffer(new(dns.Msg).SetReply(q))
		}})
	}
	var wg sync.WaitGroup
	for range 90 {
		wg.Go(func() {
			resp, err := m.ExchangeContext(t.Context(), wire)
			if err != nil {
				t.Error(err)
				return
			}
			pool.ReleaseBuf(resp)
		})
	}
	wg.Wait()
	for i := range counts {
		require.EqualValues(t, 30, counts[i].Load())
	}
}

func testTLSConfig(t *testing.T) (tls.Certificate, *tls.Config) {
	t.Helper()
	cert, err := utils.GenerateCertificate("resolver.test")
	require.NoError(t, err)
	roots := x509.NewCertPool()
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	require.NoError(t, err)
	roots.AddCert(leaf)
	return cert, &tls.Config{RootCAs: roots}
}

func testExchange(t *testing.T, u Upstream) *dns.Msg {
	t.Helper()
	q := new(dns.Msg).SetQuestion("example.test.", dns.TypeA)
	wire, err := q.Pack()
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	resp, err := u.ExchangeContext(ctx, wire)
	require.NoError(t, err)
	defer pool.ReleaseBuf(resp)
	msg := new(dns.Msg)
	require.NoError(t, msg.Unpack(*resp))
	require.Equal(t, q.Id, msg.Id)
	return msg
}

func TestMultiDoH(t *testing.T) {
	cert, client := testTLSConfig(t)
	var calls, connections [2]atomic.Int32
	var addrs []string
	for i := range calls {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls[i].Add(1)
			if r.Host != "resolver.test" || r.TLS.ServerName != "resolver.test" || r.URL.Path != "/dns-query" {
				t.Errorf("unexpected Host %q, SNI %q, path %q", r.Host, r.TLS.ServerName, r.URL.Path)
			}
			if i == 0 && calls[i].Load() == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			wire, err := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
			if err != nil {
				t.Error(err)
				return
			}
			wire[2] |= 0x80
			wire[3] |= dns.RcodeNameError
			w.Header().Set("Content-Type", "application/dns-message")
			w.Write(wire)
		}))
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
		srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				connections[i].Add(1)
			}
		}
		srv.StartTLS()
		defer srv.Close()
		addrs = append(addrs, srv.Listener.Addr().String())
	}
	opt := Opt{DialAddrs: addrs, TLSConfig: client}
	u, err := NewUpstream("https://resolver.test/dns-query", opt)
	require.NoError(t, err)
	defer u.Close()
	for _, want := range [][2]int32{{1, 1}, {1, 2}, {2, 2}} {
		require.Equal(t, dns.RcodeNameError, testExchange(t, u).Rcode)
		require.Equal(t, want, [2]int32{calls[0].Load(), calls[1].Load()})
	}
	// Even with two healthy, reusable connections, alternate per query.
	for i := range 100 {
		require.Equal(t, dns.RcodeNameError, testExchange(t, u).Rcode)
		require.EqualValues(t, 3+i/2, calls[(i+1)%2].Load())
	}
	for i := range calls {
		require.EqualValues(t, 52, calls[i].Load())
		require.EqualValues(t, 1, connections[i].Load())
	}
	bad, err := NewUpstream("https://wrong.test/dns-query", opt)
	require.NoError(t, err)
	defer bad.Close()
	q, err := new(dns.Msg).SetQuestion("example.test.", dns.TypeA).Pack()
	require.NoError(t, err)
	_, err = bad.ExchangeContext(t.Context(), q)
	var mismatch x509.HostnameError
	require.ErrorAs(t, err, &mismatch)
}

func TestMultiDoT(t *testing.T) {
	cert, client := testTLSConfig(t)
	tlsConfig := &tls.Config{Certificates: []tls.Certificate{cert}}
	l, err := tls.Listen("tcp", "127.0.0.1:0", tlsConfig)
	require.NoError(t, err)
	server := &dns.Server{Listener: l, Net: "tcp-tls", TLSConfig: tlsConfig, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		w.WriteMsg(new(dns.Msg).SetReply(q))
	})}
	go server.ActivateAndServe()
	defer server.Shutdown()
	// A real TCP connection that fails its TLS handshake.
	bad, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer bad.Close()
	var failed atomic.Int32
	go func() {
		for {
			c, err := bad.Accept()
			if err != nil {
				return
			}
			failed.Add(1)
			c.Close()
		}
	}()
	for _, scheme := range []string{"tls", "tls+pipeline"} {
		u, err := NewUpstream(scheme+"://resolver.test", Opt{DialAddrs: []string{bad.Addr().String(), l.Addr().String()}, TLSConfig: client})
		require.NoError(t, err)
		require.Equal(t, dns.RcodeSuccess, testExchange(t, u).Rcode)
		require.NoError(t, u.Close())
	}
	require.EqualValues(t, 2, failed.Load())
}

func TestMultiQUICClose(t *testing.T) {
	for _, addr := range []string{"h3://resolver.test/dns-query", "doq://resolver.test"} {
		u, err := NewUpstream(addr, Opt{DialAddrs: []string{"127.0.0.1", "::1"}})
		require.NoError(t, err)
		require.NoError(t, u.Close())
		require.NoError(t, u.Close())
		for _, target := range u.(*multiUpstream).targets {
			var socket net.PacketConn
			switch v := target.(type) {
			case *dohWithClose:
				socket = v.closer.(*quicCloser).t.Conn
			case *doqWithClose:
				socket = v.closer.t.Conn
			}
			require.ErrorIs(t, socket.SetDeadline(time.Now()), net.ErrClosed)
		}
	}
}

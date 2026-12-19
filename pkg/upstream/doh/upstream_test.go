package doh

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type mockTransport struct {
	rawQuery string
	response []byte
}

func (m *mockTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	m.rawQuery = req.URL.RawQuery
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(bytes.NewReader(m.response)),
	}, nil
}

func mockExchange(t testing.TB, endpoint string, id uint16) (*Upstream, *mockTransport, []byte) {
	t.Helper()
	q := new(dns.Msg).SetQuestion("example.test.", dns.TypeA)
	q.Id = 123
	wire, err := q.Pack()
	require.NoError(t, err)
	resp := new(dns.Msg).SetReply(q)
	resp.Id = id
	payload, err := resp.Pack()
	require.NoError(t, err)
	rt := &mockTransport{response: payload}
	u, err := NewUpstream(endpoint, rt, nil)
	require.NoError(t, err)
	t.Cleanup(func() { u.Close() })
	return u, rt, wire
}

func TestDoHResponseID(t *testing.T) {
	u, _, wire := mockExchange(t, "https://resolver.test/dns-query", 123)
	for _, exchange := range []func(context.Context, []byte) (*[]byte, error){u.ExchangeContext, u.ExchangeAttempt} {
		r, err := exchange(t.Context(), wire)
		if r != nil {
			pool.ReleaseBuf(r)
			t.Error("returned a response matching the caller's ID instead of the zero wire ID")
		}
		if err == nil {
			t.Error("accepted a nonzero wire ID")
		}
	}
}

func TestDoHGETEndpointParameters(t *testing.T) {
	const endpoint = "https://resolver.test/dns-query?token=a%2fb&dns=old&flag&x=1&%64ns=old&x=2"
	u, rt, wire := mockExchange(t, endpoint, 0)
	expected := bytes.Clone(wire)
	expected[0], expected[1] = 0, 0

	for _, exchange := range []func(context.Context, []byte) (*[]byte, error){u.ExchangeContext, u.ExchangeAttempt} {
		r, err := exchange(t.Context(), wire)
		require.NoError(t, err)
		require.Equal(t, []byte{0, 123}, (*r)[:2])
		pool.ReleaseBuf(r)
		require.Equal(t, "token=a%2fb&flag&x=1&x=2&dns="+base64.RawURLEncoding.EncodeToString(expected), rt.rawQuery)
	}
}

func BenchmarkDoHGET(b *testing.B) {
	for _, params := range []string{"", "?token=a%2fb&x=1&x=2"} {
		b.Run("endpoint"+params, func(b *testing.B) {
			u, _, wire := mockExchange(b, "https://resolver.test/dns-query"+params, 0)
			b.ReportAllocs()
			for b.Loop() {
				r, err := u.ExchangeAttempt(b.Context(), wire)
				if err != nil {
					b.Fatal(err)
				}
				pool.ReleaseBuf(r)
			}
		})
	}
}

type waitTransport struct {
	started chan struct{}
	done    chan struct{}
}

func (w waitTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	close(w.started)
	<-req.Context().Done()
	close(w.done)
	return nil, req.Context().Err()
}

func TestDoHCancelRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rt := waitTransport{make(chan struct{}), make(chan struct{})}
		u, err := NewUpstream("https://resolver.test/dns-query", rt, nil)
		require.NoError(t, err)
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		go func() {
			<-rt.started
			cancel(io.EOF)
		}()
		start := time.Now()
		_, err = u.ExchangeContext(ctx, make([]byte, 12))
		require.ErrorIs(t, err, io.EOF)
		<-rt.done
		require.Equal(t, start, time.Now(), "request outlived caller cancellation")
	})
}

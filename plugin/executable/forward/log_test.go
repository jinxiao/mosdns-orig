package fastforward

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/pkg/upstream/doh"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

type testRoundTrip func(*http.Request) (*http.Response, error)

func (f testRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestUpstreamErrorPrivacy(t *testing.T) {
	const addr = "https://SECRET_USER:SECRET_PASS@resolver.test/SECRET_PATH?token=SECRET_KEY"
	for _, tc := range []struct {
		tag   string
		rt    testRoundTrip
		want  string
		cause error
	}{
		{"", func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 403, Body: io.NopCloser(strings.NewReader("SECRET_BODY"))}, nil
		}, "HTTP status 403", nil},
		{"primary", func(r *http.Request) (*http.Response, error) {
			return nil, fmt.Errorf("sending %s: %w", r.URL, context.DeadlineExceeded)
		}, "timeout", context.DeadlineExceeded},
	} {
		t.Run(tc.want, func(t *testing.T) {
			var buf bytes.Buffer
			logger := zap.New(zapcore.NewCore(zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig()), zapcore.AddSync(&buf), zap.DebugLevel))
			u := newWrapper(2, UpstreamConfig{Addr: addr, Tag: tc.tag}, "test")
			d, err := doh.NewUpstream(addr, tc.rt, logger)
			require.NoError(t, err)
			u.u = d
			f := &Forward{logger: logger, us: []*upstreamWrapper{u}, args: &Args{}}
			defer f.Close()

			q := query_context.NewContext(new(dns.Msg).SetQuestion("example.test.", dns.TypeA))
			require.Error(t, f.Exec(t.Context(), q))
			log := buf.String()
			require.Contains(t, log, `"upstream_index":2`)
			require.Contains(t, log, `"upstream_tag":"`+tc.tag+`"`)
			require.Contains(t, log, tc.want)
			require.NotContains(t, log, "SECRET")
			require.NotContains(t, log, "dns=")

			// The DoH error must also be safe to print outside the forward logger.
			_, err = d.ExchangeAttempt(t.Context(), make([]byte, 12))
			require.ErrorContains(t, err, tc.want)
			require.NotContains(t, err.Error(), "SECRET")
			if tc.cause != nil {
				require.ErrorIs(t, err, tc.cause)
			}
		})
	}
}

func TestInvalidAddressPrivacy(t *testing.T) {
	for _, addr := range []string{"https://SECRET_USER:SECRET_PASS@resolver.test/%XX?token=SECRET_KEY", "https://resolver.test:SECRET_PORT/path"} {
		_, err := CheckForward(ParseArgs(addr))
		require.Error(t, err)
		require.NotContains(t, err.Error(), "SECRET")
	}
}

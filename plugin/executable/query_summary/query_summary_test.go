package query_summary

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"testing"

	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/pkg/server_handler"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

func queryLogger(w io.Writer, level zapcore.Level) *zap.Logger {
	enc := zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig())
	return zap.New(zapcore.NewCore(enc, zapcore.AddSync(w), level))
}

func TestQueryFields(t *testing.T) {
	var output bytes.Buffer
	logger := queryLogger(&output, zap.InfoLevel)
	summary := NewSummaryLogger(logger, "")
	q := query_context.NewContext(new(dns.Msg).SetQuestion("example.test.", dns.TypeAAAA))
	q.ServerMeta.ClientAddr = netip.MustParseAddr("192.0.2.1")
	q.EnableTrace(logger)
	errQuery := errors.New("failed query")
	next := sequence.NewChainWalker([]*sequence.ChainNode{{E: sequence.ExecutableFunc(
		func(context.Context, *query_context.Context) error { return errQuery },
	)}}, nil)
	entry := sequence.ExecutableFunc(func(ctx context.Context, q *query_context.Context) error {
		return summary.Exec(ctx, q, next)
	})
	h := server_handler.NewEntryHandler(server_handler.EntryHandlerOpts{Entry: entry, Logger: logger})
	require.Equal(t, dns.RcodeServerFailure, h.Resolve(t.Context(), q).Rcode)

	// Summary, entry error and result must all be searchable by the same keys.
	decoder := json.NewDecoder(&output)
	events := make(map[string]map[string]any)
	for decoder.More() {
		var fields map[string]any
		require.NoError(t, decoder.Decode(&fields))
		events[fields["msg"].(string)] = fields
	}
	for _, msg := range []string{"query summary", "entry err", "trace result"} {
		fields := events[msg]
		require.NotNil(t, fields, msg)
		require.Equal(t, float64(q.Id()), fields["uqid"])
		require.Equal(t, "192.0.2.1", fields["client"])
		require.Equal(t, "example.test.", fields["qname"])
		require.Equal(t, float64(dns.TypeAAAA), fields["qtype"])
		require.Equal(t, float64(dns.ClassINET), fields["qclass"])
		require.Contains(t, fields, "elapsed")
		if msg == "trace result" {
			require.Equal(t, float64(dns.RcodeServerFailure), fields["rcode"])
			require.NotContains(t, fields, "error")
		} else {
			require.Equal(t, errQuery.Error(), fields["error"])
			require.NotContains(t, fields, "rcode")
		}
	}
}

func TestSummaryAfterResponse(t *testing.T) {
	var output bytes.Buffer
	summary := NewSummaryLogger(queryLogger(&output, zap.InfoLevel), "finished")
	q := query_context.NewContext(new(dns.Msg).SetQuestion("example.test.", dns.TypeA))
	next := sequence.NewChainWalker([]*sequence.ChainNode{{E: sequence.ExecutableFunc(
		func(_ context.Context, q *query_context.Context) error {
			q.SetResponse(new(dns.Msg).SetRcode(q.Q(), dns.RcodeNameError))
			return nil
		},
	)}}, nil)
	require.NoError(t, summary.Exec(t.Context(), q, next))
	var fields map[string]any
	require.NoError(t, json.Unmarshal(output.Bytes(), &fields))
	require.Equal(t, "finished", fields["msg"])
	require.Equal(t, float64(dns.RcodeNameError), fields["rcode"])
	require.NotContains(t, fields, "client")
	require.NotContains(t, fields, "error")
}

func TestDisabledSummary(t *testing.T) {
	var output bytes.Buffer
	summary := NewSummaryLogger(queryLogger(&output, zap.WarnLevel), "")
	q := query_context.NewContext(new(dns.Msg).SetQuestion("example.test.", dns.TypeA))
	errQuery := errors.New("failed query")
	next := sequence.NewChainWalker([]*sequence.ChainNode{{E: sequence.ExecutableFunc(
		func(context.Context, *query_context.Context) error { return errQuery },
	)}}, nil)
	ctx := t.Context()
	allocs := testing.AllocsPerRun(100, func() {
		if summary.Exec(ctx, q, next) != errQuery {
			t.Fatal("disabled logging must still propagate the next rule's error")
		}
	})
	require.Zero(t, allocs)
	require.Empty(t, output.String())
}

func BenchmarkQuerySummary(b *testing.B) {
	for _, level := range []zapcore.Level{zap.WarnLevel, zap.InfoLevel} {
		b.Run(level.String(), func(b *testing.B) {
			summary := NewSummaryLogger(queryLogger(io.Discard, level), "")
			q := query_context.NewContext(new(dns.Msg).SetQuestion("example.test.", dns.TypeA))
			q.ServerMeta.ClientAddr = netip.MustParseAddr("192.0.2.1")
			q.SetResponse(new(dns.Msg).SetReply(q.Q()))
			next := sequence.NewChainWalker(nil, nil)
			ctx := b.Context()
			b.ReportAllocs()
			for b.Loop() {
				if err := summary.Exec(ctx, q, next); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

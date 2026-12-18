package query_context

import "go.uber.org/zap"

var traceKey = RegKey()

// EnableTrace adds a query-scoped logger. Copies of the context can safely
// share the logger, including branches that finish after the client reply.
func (ctx *Context) EnableTrace(l *zap.Logger) {
	if ctx.TraceLogger() != nil || !l.Core().Enabled(zap.InfoLevel) {
		return
	}
	q := ctx.QQuestion()
	client := zap.Skip()
	if addr := ctx.ServerMeta.ClientAddr; addr.IsValid() {
		client = zap.String("client", addr.String())
	}
	ctx.StoreValue(traceKey, l.With(
		zap.Uint32("uqid", ctx.Id()), client, zap.String("qname", q.Name),
		zap.Uint16("qtype", q.Qtype), zap.Uint16("qclass", q.Qclass),
	))
}

// TraceLogger returns nil unless a diagnostic query or query_trace enabled tracing.
func (ctx *Context) TraceLogger() *zap.Logger {
	v, _ := ctx.GetValue(traceKey)
	l, _ := v.(*zap.Logger)
	return l
}

// ResponseSource belongs to one answer, not the shared event log. Parallel
// branches can each select an upstream before fallback chooses the winner.
type ResponseSource struct {
	Kind    string `json:"kind"`
	Plugin  string `json:"plugin,omitempty"`
	Tag     string `json:"tag,omitempty"`
	Index   *int   `json:"index,omitempty"`
	Address string `json:"address,omitempty"`
}

func (ctx *Context) SetResponseSource(source ResponseSource) {
	ctx.source = &source
}

func (ctx *Context) ResponseSource() ResponseSource {
	if ctx.source != nil {
		return *ctx.source
	}
	return ResponseSource{Kind: "local"}
}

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
	l = l.With(zap.Uint32("uqid", ctx.Id()), zap.String("qname", q.Name), zap.Uint16("qtype", q.Qtype))
	if addr := ctx.ServerMeta.ClientAddr; addr.IsValid() {
		l = l.With(zap.Stringer("client", addr))
	}
	ctx.StoreValue(traceKey, l)
}

// TraceLogger returns nil unless a diagnostic query or query_trace enabled tracing.
func (ctx *Context) TraceLogger() *zap.Logger {
	v, _ := ctx.GetValue(traceKey)
	l, _ := v.(*zap.Logger)
	return l
}

package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"

	"go.uber.org/zap"
)

var (
	errListenerCtxCanceled   = errors.New("listener ctx canceled")
	errConnectionCtxCanceled = errors.New("connection ctx canceled")
)

var (
	nopLogger = zap.NewNop()
)

// A peer can supply arbitrary error text (e.g. a QUIC close reason).
// Log the failure category and never serialize the original error.
func warnWriteError(logger *zap.Logger, client netip.Addr, err error) {
	if errors.Is(err, net.ErrClosed) || errors.Is(err, context.Canceled) {
		return
	}
	if ce := logger.Check(zap.WarnLevel, "failed to write response"); ce != nil {
		ce.Write(zap.Stringer("client", client), zap.String("error_type", fmt.Sprintf("%T", err)), zap.Bool("timeout", os.IsTimeout(err)))
	}
}

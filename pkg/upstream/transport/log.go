package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"

	"github.com/IrineSistiana/mosdns/v5/pkg/dnsutils"
	"github.com/miekg/dns"
)

// HTTPStatusError carries only the status code, never the server's response text.
type HTTPStatusError int

func (e HTTPStatusError) Error() string { return fmt.Sprintf("HTTP status %d", e) }

// ErrorSummary keeps diagnostics from known types without logging arbitrary
// error text. Wrapped errors can include credentials, DNS packets and URLs.
func ErrorSummary(err error) string {
	if status, ok := errors.AsType[HTTPStatusError](err); ok {
		return status.Error()
	}
	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return "TLS certificate verification failed"
	}
	if e, ok := errors.AsType[net.Error](err); ok && e.Timeout() {
		return "timeout"
	}
	if e, ok := errors.AsType[syscall.Errno](err); ok {
		return e.Error()
	}
	if _, ok := errors.AsType[*net.DNSError](err); ok {
		return "name resolution failed"
	}
	if _, ok := errors.AsType[*dns.Error](err); ok {
		return "invalid DNS message"
	}
	for _, known := range []error{
		context.Canceled, context.DeadlineExceeded, io.EOF, io.ErrUnexpectedEOF,
		net.ErrClosed, ErrClosedTransport, ErrPayloadOverFlow, ErrTDCClosed, ErrTDCTooManyQueries,
		dnsutils.ErrPayloadTooSmall,
	} {
		if errors.Is(err, known) {
			return known.Error()
		}
	}
	return "upstream transport failure"
}

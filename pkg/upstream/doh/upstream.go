/*
 * Copyright (C) 2020-2022, IrineSistiana
 *
 * This file is part of mosdns.
 *
 * mosdns is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * mosdns is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package doh

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	urlpkg "net/url"
	"strings"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/dnsutils"
	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
	"github.com/IrineSistiana/mosdns/v5/pkg/upstream/transport"
	"github.com/IrineSistiana/mosdns/v5/pkg/utils"
	"github.com/miekg/dns"
	"go.uber.org/zap"
)

const (
	defaultDoHTimeout = time.Second * 6
)

var nopLogger = zap.NewNop()

// Upstream is a DNS-over-HTTPS (RFC 8484) upstream.
type Upstream struct {
	rt          http.RoundTripper
	logger      *zap.Logger // non-nil
	urlTemplate *urlpkg.URL
	reqTemplate *http.Request
	queryPrefix string
}

func NewUpstream(endPoint string, rt http.RoundTripper, logger *zap.Logger) (*Upstream, error) {
	req, err := http.NewRequest(http.MethodGet, endPoint, nil)
	if err != nil {
		return nil, errors.New("failed to parse DoH request URL")
	}

	req.Header["Accept"] = []string{"application/dns-message"}
	req.Header["User-Agent"] = nil // Don't let go http send a default user agent header.

	if logger == nil {
		logger = nopLogger
	}
	return &Upstream{
		rt:          rt,
		logger:      logger,
		urlTemplate: req.URL,
		reqTemplate: req,
		queryPrefix: queryPrefix(req.URL.RawQuery),
	}, nil
}

// Preserve the order and escaping of endpoint parameters. Only the dns
// parameter belongs to the individual request, including escaped spellings.
func queryPrefix(raw string) string {
	if raw == "" {
		return "dns="
	}
	var prefix strings.Builder
	prefix.Grow(len(raw) + len("&dns="))
	for param := range strings.SplitSeq(raw, "&") {
		key, _, _ := strings.Cut(param, "=")
		if name, _ := urlpkg.QueryUnescape(key); name == "dns" || param == "" {
			continue
		}
		prefix.WriteString(param)
		prefix.WriteByte('&')
	}
	prefix.WriteString("dns=")
	return prefix.String()
}

// Close releases the connection pool owned by this DoH target.
func (u *Upstream) Close() error {
	if c, ok := u.rt.(io.Closer); ok {
		return c.Close()
	}
	if c, ok := u.rt.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
	return nil
}

var (
	bufPool4k = pool.NewBytesBufPool(4096)
)

func (u *Upstream) ExchangeContext(ctx context.Context, q []byte) (*[]byte, error) {
	// Preserve the single-target timeout without detaching the request from
	// a shorter caller deadline or the cancellation of a losing forward.
	if d, ok := ctx.Deadline(); !ok || time.Until(d) > defaultDoHTimeout {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultDoHTimeout)
		defer cancel()
	}
	r, err := u.ExchangeAttempt(ctx, q)
	if err != nil && ctx.Err() == nil {
		if ce := u.logger.Check(zap.DebugLevel, "exchange failed"); ce != nil {
			ce.Write(zap.String("error", transport.ErrorSummary(err)))
		}
	}
	return r, err
}

// ExchangeAttempt cancels the HTTP request when this address's time slice
// expires. Do not keep a stale request running during failover.
func (u *Upstream) ExchangeAttempt(ctx context.Context, q []byte) (*[]byte, error) {
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	bp := pool.GetBuf(len(q))
	defer pool.ReleaseBuf(bp)
	wire := *bp
	copy(wire, q)

	// In order to maximize HTTP cache friendliness, DoH clients using media
	// formats that include the ID field from the DNS message header, such
	// as "application/dns-message", SHOULD use a DNS ID of 0 in every DNS
	// request.
	// https://tools.ietf.org/html/rfc8484#section-4.1
	wire[0] = 0
	wire[1] = 0

	queryLen := len(u.queryPrefix) + base64.RawURLEncoding.EncodedLen(len(wire))
	queryBuf := make([]byte, queryLen)

	p := copy(queryBuf, u.queryPrefix)

	// Padding characters for base64url MUST NOT be included.
	// See: https://tools.ietf.org/html/rfc8484#section-6.
	base64.RawURLEncoding.Encode(queryBuf[p:], wire)

	r, err := u.exchange(ctx, utils.BytesToStringUnsafe(queryBuf))
	if ctx.Err() != nil {
		if r != nil {
			pool.ReleaseBuf(r)
		}
		return nil, context.Cause(ctx)
	}
	if r != nil {
		binary.BigEndian.PutUint16(*r, binary.BigEndian.Uint16(q))
	}
	return r, err
}

// Preserve errors.Is/As for callers without formatting arbitrary HTTP errors.
type requestError struct {
	op    string
	cause error
}

func (e *requestError) Error() string { return e.op + ": " + transport.ErrorSummary(e.cause) }
func (e *requestError) Unwrap() error { return e.cause }

func (u *Upstream) exchange(ctx context.Context, dnsQuery string) (*[]byte, error) {
	req := u.reqTemplate.WithContext(ctx)
	req.URL = new(urlpkg.URL)
	*req.URL = *u.urlTemplate
	req.URL.RawQuery = dnsQuery
	resp, err := u.rt.RoundTrip(req)
	if err != nil {
		return nil, &requestError{"http request failed", err}
	}
	defer resp.Body.Close()

	// check status code
	if resp.StatusCode != http.StatusOK {
		// Drain small error responses for connection reuse. Never log the body.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		return nil, transport.HTTPStatusError(resp.StatusCode)
	}

	bb := bufPool4k.Get()
	defer bufPool4k.Release(bb)
	_, err = bb.ReadFrom(io.LimitReader(resp.Body, dns.MaxMsgSize))
	if err != nil {
		return nil, &requestError{"failed to read http body", err}
	}
	if bb.Len() < dnsutils.DnsHeaderLen {
		return nil, dnsutils.ErrPayloadTooSmall
	}
	// Verify the ID sent on the wire before restoring the caller's ID.
	if binary.BigEndian.Uint16(bb.Bytes()) != 0 {
		return nil, dns.ErrId
	}
	payload := pool.GetBuf(bb.Len())
	copy(*payload, bb.Bytes())
	return payload, nil
}

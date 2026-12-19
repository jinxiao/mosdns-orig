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

package transport

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/dnsutils"
	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
	"github.com/miekg/dns"
	"go.uber.org/zap"
)

const (
	// Most servers will send SERVFAIL after 3~5s. If no resp, connection may be dead.
	reuseConnQueryTimeout = time.Second * 6
)

// ReuseConnTransport is for old tcp protocol. (no pipelining)
type ReuseConnTransport struct {
	dialFunc    func(ctx context.Context) (NetConn, error)
	dialTimeout time.Duration
	idleTimeout time.Duration
	logger      *zap.Logger // non-nil
	ctx         context.Context
	ctxCancel   context.CancelCauseFunc

	m         sync.Mutex // protect following fields
	closed    bool
	idleConns map[*reusableConn]struct{}
	conns     map[*reusableConn]struct{}

	// for testing
	testWaitRespTimeout time.Duration
}

type ReuseConnOpts struct {
	// DialContext specifies the method to dial a connection to the server.
	// DialContext MUST NOT be nil.
	DialContext func(ctx context.Context) (NetConn, error)

	// DialTimeout specifies the timeout for DialFunc.
	// Default is defaultDialTimeout.
	DialTimeout time.Duration

	// Default is defaultIdleTimeout
	IdleTimeout time.Duration

	Logger *zap.Logger
}

func NewReuseConnTransport(opt ReuseConnOpts) *ReuseConnTransport {
	ctx, cancel := context.WithCancelCause(context.Background())
	t := &ReuseConnTransport{
		ctx:       ctx,
		ctxCancel: cancel,
		idleConns: make(map[*reusableConn]struct{}),
		conns:     make(map[*reusableConn]struct{}),
	}
	t.dialFunc = opt.DialContext
	setDefaultGZ(&t.dialTimeout, opt.DialTimeout, defaultDialTimeout)
	setDefaultGZ(&t.idleTimeout, opt.IdleTimeout, defaultIdleTimeout)
	setNonNilLogger(&t.logger, opt.Logger)

	return t
}

func (t *ReuseConnTransport) ExchangeContext(ctx context.Context, m []byte) (*[]byte, error) {
	const maxRetry = 2

	if len(m) < dnsHeaderLen {
		return nil, dnsutils.ErrPayloadTooSmall
	}
	if len(m) > dns.MaxMsgSize {
		return nil, ErrPayloadOverFlow
	}
	for retry := 0; ; retry++ {
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		c, err := t.getIdleConn()
		if err != nil {
			return nil, err
		}
		isNewConn := c == nil
		if isNewConn {
			c, err = t.getNewConn(ctx)
			if err != nil {
				return nil, err
			}
		}

		resp, err := c.exchange(ctx, m)
		if err == nil {
			return resp, nil
		}
		if cause := queryExpired(ctx); cause != nil {
			return nil, cause
		}
		// A stale idle connection may have failed. Do not retry an ID mismatch.
		if isNewConn || retry >= maxRetry || err == dns.ErrId {
			return nil, err
		}
	}
}

// getNewConn dials independently of the caller so a late connection can be reused.
func (t *ReuseConnTransport) getNewConn(ctx context.Context) (*reusableConn, error) {
	callCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type dialRes struct {
		c   *reusableConn
		err error
	}
	dialChan := make(chan dialRes)
	go func() {
		dialCtx, cancelDial := context.WithTimeout(t.ctx, t.dialTimeout)
		defer cancelDial()

		var rc *reusableConn
		c, err := t.dialFunc(dialCtx)
		if err != nil {
			if ce := t.logger.Check(zap.WarnLevel, "fail to dial reusable conn"); ce != nil {
				ce.Write(zap.String("error", ErrorSummary(err)))
			}
			if c != nil {
				c.Close()
			}
		} else if c != nil {
			rc = t.newReusableConn(c)
			if rc == nil { // transport closed
				c.Close()
				err = ErrClosedTransport
			}
		}

		select {
		case dialChan <- dialRes{c: rc, err: err}:
		case <-callCtx.Done(): // caller canceled getNewConn() call
			if rc != nil { // put this conn to pool
				t.setIdle(rc)
			}
		}
	}()

	select {
	case <-callCtx.Done():
		return nil, context.Cause(ctx)
	case <-t.ctx.Done():
		return nil, context.Cause(t.ctx)
	case res := <-dialChan:
		return res.c, res.err
	}
}

func (t *ReuseConnTransport) setIdle(c *reusableConn) {
	// Also applies when dialing completed after the caller canceled.
	if err := c.c.SetReadDeadline(time.Now().Add(t.idleTimeout)); err != nil {
		c.closeWithErr(err)
		return
	}
	t.m.Lock()
	defer t.m.Unlock()
	if t.closed {
		return
	}
	if _, ok := t.conns[c]; ok {
		t.idleConns[c] = struct{}{}
	}
}

// getIdleConn returns a *reusableConn from conn pool, or nil if no conn
// is idle.
func (t *ReuseConnTransport) getIdleConn() (*reusableConn, error) {
	t.m.Lock()
	defer t.m.Unlock()
	if t.closed {
		return nil, ErrClosedTransport
	}

	for c := range t.idleConns {
		delete(t.idleConns, c)
		return c, nil
	}
	return nil, nil
}

// Close closes ReuseConnTransport and all its connections.
// It always returns a nil error.
func (t *ReuseConnTransport) Close() error {
	t.m.Lock()
	if t.closed {
		t.m.Unlock()
		return nil
	}
	t.closed = true
	// Detach the maps before waiting on closeOnce. A concurrent read error
	// may already be inside closeOnce and waiting for t.m.
	conns := t.conns
	t.conns, t.idleConns = nil, nil
	t.m.Unlock()

	t.ctxCancel(ErrClosedTransport)
	for c := range conns {
		c.closeWithErr(ErrClosedTransport)
	}
	return nil
}

type reusableConn struct {
	c NetConn
	t *ReuseConnTransport

	waitingResp atomic.Bool
	respChan    chan *[]byte

	closeOnce   sync.Once
	closeNotify chan struct{}
	closeErr    error
}

// return nil if transport was closed
func (t *ReuseConnTransport) newReusableConn(c NetConn) *reusableConn {
	rc := &reusableConn{
		c:           c,
		t:           t,
		respChan:    make(chan *[]byte),
		closeNotify: make(chan struct{}),
	}

	t.m.Lock()
	if t.closed { // t was closed.
		t.m.Unlock()
		return nil
	}
	t.conns[rc] = struct{}{}
	t.m.Unlock()
	go rc.readLoop()
	return rc
}

var (
	errUnexpectedResp = errors.New("server misbehaving: unexpected response")
)

func (c *reusableConn) readLoop() {
	for {
		resp, err := dnsutils.ReadRawMsgFromTCP(c.c)
		if err != nil {
			c.closeWithErr(err)
			return
		}

		if !c.waitingResp.Swap(false) {
			pool.ReleaseBuf(resp)
			c.closeWithErr(errUnexpectedResp)
			return
		}

		// An unbuffered send transfers ownership only to a live exchange.
		// On cancellation or a failed write the reader still owns the buffer.
		select {
		case c.respChan <- resp:
		case <-c.closeNotify:
			pool.ReleaseBuf(resp)
			return
		}
	}
}

func (c *reusableConn) closeWithErr(err error) {
	if err == nil {
		err = net.ErrClosed
	}
	c.closeOnce.Do(func() {
		c.t.m.Lock()
		delete(c.t.conns, c)
		delete(c.t.idleConns, c)
		c.t.m.Unlock()

		c.closeErr = err
		close(c.closeNotify)
		// TLS Close may spend five seconds writing close_notify to a
		// stalled peer. Abort failed exchanges at the socket, but keep
		// graceful TLS shutdown for an explicit transport Close.
		if conn, ok := c.c.(*tls.Conn); ok && err != ErrClosedTransport {
			conn.NetConn().Close()
			return
		}
		c.c.Close()
	})
}

func (c *reusableConn) exchange(ctx context.Context, q []byte) (*[]byte, error) {
	waitRespTimeout := reuseConnQueryTimeout
	if c.t.testWaitRespTimeout > 0 {
		waitRespTimeout = c.t.testWaitRespTimeout
	}
	deadline := time.Now().Add(waitRespTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := c.c.SetDeadline(deadline); err != nil {
		c.closeWithErr(err)
		return nil, err
	}
	if ctx.Err() != nil {
		c.t.setIdle(c)
		return nil, context.Cause(ctx)
	}

	payload, err := copyMsgWithLenHdr(q)
	if err != nil {
		c.t.setIdle(c)
		return nil, err
	}
	c.waitingResp.Store(true)
	// A losing upstream can be canceled well before its socket deadline.
	// This connection belongs exclusively to the current request.
	stop := context.AfterFunc(ctx, func() { c.closeWithErr(context.Canceled) })
	_, err = c.c.Write(*payload)
	pool.ReleaseBuf(payload)
	if !stop() {
		c.closeWithErr(context.Cause(ctx))
		return nil, context.Cause(ctx)
	}
	if err != nil {
		c.closeWithErr(err)
		return nil, err
	}

	select {
	case resp := <-c.respChan:
		if binary.BigEndian.Uint16(*resp) != binary.BigEndian.Uint16(q) {
			pool.ReleaseBuf(resp)
			c.closeWithErr(dns.ErrId)
			return nil, dns.ErrId
		}
		c.t.setIdle(c)
		return resp, nil
	case <-c.closeNotify:
		return nil, c.closeErr
	case <-ctx.Done():
		err := context.Cause(ctx)
		c.closeWithErr(err)
		return nil, err
	}
}

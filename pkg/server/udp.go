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

package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/IrineSistiana/mosdns/v5/internal/dnswire"
	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
	"github.com/miekg/dns"
	"go.uber.org/zap"
)

const (
	udpWorkers            = 32
	defaultUDPConcurrency = 4096
	defaultUDPBatchSize   = 16
	udpBatchThreshold     = 64
)

type UDPServerOpts struct {
	Logger *zap.Logger
	// MaxConcurrent bounds live handlers per listener. Zero selects 4096.
	MaxConcurrent int
	// BatchSize selects automatic (0), single (1) or Linux batch (2-32) I/O.
	BatchSize int
}

func (o UDPServerOpts) Validate() error {
	if o.MaxConcurrent < 0 {
		return errors.New("max_concurrent must be non-negative")
	}
	if o.BatchSize < 0 || o.BatchSize > 32 {
		return errors.New("batch_size must be in [0,32]")
	}
	return nil
}

type udpPeer struct {
	addr      netip.AddrPort
	batchAddr *net.UDPAddr
	oob       []byte
}

type udpJob struct {
	peer  udpPeer
	query *dns.Msg
}

type udpReply struct {
	peer    udpPeer
	payload *[]byte
}

type udpServer struct {
	ctx      context.Context
	conn     *net.UDPConn
	handler  Handler
	logger   *zap.Logger
	readOOB  getSrcAddrFromOOB
	writeOOB writeSrcAddrToOOB

	jobs        chan udpJob
	workers     sync.WaitGroup
	active      atomic.Int64
	limit       int64
	nextWarning time.Time // reader only
	replies     chan udpReply
}

// ServeUDP runs until the listener is closed or a read fails.
func ServeUDP(c *net.UDPConn, h Handler, opts UDPServerOpts) error {
	if err := opts.Validate(); err != nil {
		return err
	}
	if opts.Logger == nil {
		opts.Logger = nopLogger
	}
	if opts.MaxConcurrent == 0 {
		opts.MaxConcurrent = defaultUDPConcurrency
	}
	adaptive := opts.BatchSize == 0
	if adaptive {
		opts.BatchSize = defaultUDPBatchSize
	}
	reader, writer, err := initOobHandler(c)
	if err != nil {
		return fmt.Errorf("failed to init oob handler, %w", err)
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	s := &udpServer{
		ctx: ctx, conn: c, handler: h, logger: opts.Logger,
		readOOB: reader, writeOOB: writer,
		jobs: make(chan udpJob), limit: int64(opts.MaxConcurrent),
	}
	var batch udpBatchConn
	if opts.BatchSize > 1 {
		batch = newUDPBatchConn(c)
		if batch != nil {
			s.replies = make(chan udpReply, opts.BatchSize*2)
			go s.writeBatches(batch, opts.BatchSize)
		}
	}
	defer func() {
		cancel(errListenerCtxCanceled)
		close(s.jobs)
		if s.replies != nil {
			// Keep late handlers from sending to a closed channel. ServeUDP must
			// return on socket close even if a plugin ignores cancellation.
			go func() { s.workers.Wait(); close(s.replies) }()
		}
	}()
	for range min(udpWorkers, opts.MaxConcurrent) {
		s.workers.Go(func() {
			for job := range s.jobs {
				s.handle(job)
			}
		})
	}
	return s.readLoop(batch, opts.BatchSize, adaptive)
}

func (s *udpServer) readLoop(batch udpBatchConn, size int, adaptive bool) error {
	var slots udpReadSlots
	var singleReads int
	rb := pool.GetBuf(dns.MaxMsgSize)
	defer pool.ReleaseBuf(rb)
	var ob []byte
	if s.readOOB != nil {
		ob = make([]byte, 1024)
	}
	for {
		// At light load the single-packet API avoids allocating a UDPAddr
		// for every packet. Allocate additional receive slots only on demand.
		if batch != nil && (!adaptive || (singleReads == 0 && s.active.Load() >= udpBatchThreshold)) {
			if slots == nil {
				slots = newUDPReadSlots(size, s.readOOB != nil)
			}
			n, err := slots.read(batch, s)
			if err == nil {
				// A slow upstream can keep many handlers busy even on a quiet
				// socket. Back off after a short read instead of polling in batches.
				if adaptive && n < size {
					singleReads = udpBatchThreshold
				}
				continue
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			// Some kernels or sandboxes deny recvmmsg. Retry on the portable path.
			s.logger.Warn("UDP batch read failed, switching to single reads", zap.Error(err))
			batch = nil
			slots = nil
		}
		n, nn, _, addr, err := s.conn.ReadMsgUDPAddrPort(*rb, ob)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			if n == 0 {
				return fmt.Errorf("unexpected read err: %w", err)
			}
			s.logger.Warn("read err", zap.Error(err))
			continue
		}
		s.dispatch((*rb)[:n], ob[:nn], udpPeer{addr: addr})
		if singleReads > 0 {
			singleReads--
		}
	}
}

// Only the reader admits queries. Never queue a fast request behind a
// blocked upstream. Bound the number of live handlers even on overload.
func (s *udpServer) dispatch(wire, oob []byte, peer udpPeer) {
	if s.active.Load() >= s.limit {
		if now := time.Now(); !now.Before(s.nextWarning) {
			s.nextWarning = now.Add(time.Second)
			s.logger.Warn("UDP concurrency limit reached, dropping query", zap.Int64("limit", s.limit))
		}
		return
	}
	q, err := dnswire.Unpack(wire)
	if err != nil {
		if ce := s.logger.Check(zap.WarnLevel, "invalid msg"); ce != nil {
			ce.Write(zap.Stringer("client", peer.addr.Addr()), zap.Int("bytes", len(wire)))
		}
		return
	}
	if s.readOOB != nil {
		ip, err := s.readOOB(oob)
		if err != nil {
			s.logger.Error("failed to get dst address from oob", zap.Error(err))
		} else {
			// Marshal before the reader reuses the ancillary data buffer.
			peer.oob = s.writeOOB(ip)
		}
	}
	job := udpJob{peer: peer, query: q}
	s.active.Add(1)
	select {
	case s.jobs <- job:
	default:
		s.workers.Go(func() { s.handle(job) })
	}
}

func (s *udpServer) handle(job udpJob) {
	defer s.active.Add(-1)
	p := s.handler.Handle(s.ctx, job.query, QueryMeta{ClientAddr: job.peer.addr.Addr(), FromUDP: true}, pool.PackBuffer)
	if p == nil {
		return
	}
	reply := udpReply{peer: job.peer, payload: p}
	if job.peer.batchAddr != nil {
		select {
		case s.replies <- reply:
			return
		default: // never wait for space in the batch writer
		}
	}
	s.writeOne(reply)
	pool.ReleaseBuf(p)
}

func (s *udpServer) writeOne(r udpReply) {
	if _, _, err := s.conn.WriteMsgUDPAddrPort(*r.payload, r.peer.oob, r.peer.addr); err != nil {
		warnWriteError(s.logger, r.peer.addr.Addr(), err)
	}
}

type getSrcAddrFromOOB func(oob []byte) (net.IP, error)
type writeSrcAddrToOOB func(ip net.IP) []byte

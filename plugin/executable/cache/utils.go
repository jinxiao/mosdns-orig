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

package cache

import (
	"bytes"
	"encoding/binary"
	"hash/maphash"
	"strings"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/cache"
	"github.com/IrineSistiana/mosdns/v5/pkg/dnsutils"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/pkg/utils"
	"github.com/miekg/dns"
	"golang.org/x/exp/constraints"
)

type key string

var seed = maphash.MakeSeed()

func (k key) Sum() uint64 {
	return maphash.String(seed, string(k))
}

const (
	adBit = 1 << iota
	cdBit
	doBit
	rdBit
	ecsBit
)

const keyHeaderSize = 5 // flags, QTYPE, QCLASS

// getMsgKey returns an empty key for uncacheable queries. The name is
// last so it needs no length field, even for escaped presentation names.
func getMsgKey(q *dns.Msg) string {
	if q.Response || q.Opcode != dns.OpcodeQuery || len(q.Question) != 1 {
		return ""
	}

	question := q.Question[0]
	b := byte(0)
	// RFC 6840 section 5.7: AD in a query signals interest in AD in the answer.
	if q.AuthenticatedData {
		b |= adBit
	}
	if q.CheckingDisabled {
		b |= cdBit
	}
	if q.RecursionDesired {
		b |= rdBit
	}
	// Query contexts normally contain exactly one OPT. Avoid walking
	// the additional section and calling RR.Header on that path.
	var opt *dns.OPT
	if len(q.Extra) == 1 {
		opt, _ = q.Extra[0].(*dns.OPT)
	} else if len(q.Extra) > 1 {
		opt = q.IsEdns0()
	}
	if opt != nil {
		if opt.Do() {
			b |= doBit
		}
		if len(opt.Option) != 0 {
			ecs, ok := dnsutils.ECSOption(opt)
			if !ok {
				return ""
			}
			if ecs != nil {
				var scratch [18]byte
				subnet := dnsutils.SubnetKey(ecs, &scratch)
				if subnet == nil || ecs.SourceScope != 0 {
					return ""
				}
				buf := newKey(question, b|ecsBit, len(subnet))
				copy(buf[keyHeaderSize:], subnet)
				return utils.BytesToStringUnsafe(buf)
			}
		}
	}
	return utils.BytesToStringUnsafe(newKey(question, b, 0))
}

func newKey(question dns.Question, b byte, subnetLen int) []byte {
	buf := make([]byte, keyHeaderSize+subnetLen+len(question.Name))
	buf[0] = b
	binary.BigEndian.PutUint16(buf[1:3], question.Qtype)
	binary.BigEndian.PutUint16(buf[3:5], question.Qclass)
	copy(buf[keyHeaderSize+subnetLen:], question.Name)
	return buf
}

type item struct {
	resp           *dns.Msg
	storedTime     time.Time
	expirationTime time.Time
}

func copyNoOpt(m *dns.Msg) *dns.Msg {
	if m == nil {
		return nil
	}

	m2 := new(dns.Msg)
	m2.MsgHdr = m.MsgHdr
	m2.Compress = m.Compress

	if len(m.Question) > 0 {
		m2.Question = make([]dns.Question, len(m.Question))
		copy(m2.Question, m.Question)
	}

	lenExtra := len(m.Extra)
	for _, r := range m.Extra {
		if r.Header().Rrtype == dns.TypeOPT {
			lenExtra--
		}
	}

	s := make([]dns.RR, len(m.Answer)+len(m.Ns)+lenExtra)
	m2.Answer, s = s[:0:len(m.Answer)], s[len(m.Answer):]
	m2.Ns, s = s[:0:len(m.Ns)], s[len(m.Ns):]
	m2.Extra = s[:0:lenExtra]

	for _, r := range m.Answer {
		m2.Answer = append(m2.Answer, dns.Copy(r))
	}
	for _, r := range m.Ns {
		m2.Ns = append(m2.Ns, dns.Copy(r))
	}

	for _, r := range m.Extra {
		if r.Header().Rrtype == dns.TypeOPT {
			continue
		}
		m2.Extra = append(m2.Extra, dns.Copy(r))
	}
	return m2
}

func min[T constraints.Ordered](a, b T) T {
	if a < b {
		return a
	}
	return b
}

// Single-answer hits own their mutable records and slice backing arrays.
// Co-allocate the ECS data only when the upstream supplied a scope.
func copyHit(m *dns.Msg) *dns.Msg {
	if len(m.Question) != 1 || len(m.Answer) != 1 || len(m.Ns) != 0 {
		return copyComplexHit(m)
	}
	type hit struct {
		msg      dns.Msg
		question [1]dns.Question
		answer   [1]dns.RR
	}
	var r *hit
	switch len(m.Extra) {
	case 0:
		r = new(hit)
	case 1:
		opt, ok := m.Extra[0].(*dns.OPT)
		if !ok || len(opt.Option) != 1 {
			return copyComplexHit(m)
		}
		ecs, ok := opt.Option[0].(*dns.EDNS0_SUBNET)
		if !ok {
			return copyComplexHit(m)
		}
		h := &struct {
			hit
			extra   [1]dns.RR
			opt     dns.OPT
			options [1]dns.EDNS0
			ecs     dns.EDNS0_SUBNET
			ip      [16]byte
		}{opt: *opt, ecs: *ecs}
		h.ecs.Address = append(h.ip[:0], ecs.Address...)
		h.options[0] = &h.ecs
		h.opt.Option = h.options[:]
		h.extra[0] = &h.opt
		h.msg.Extra = h.extra[:]
		r = &h.hit
	default:
		return copyComplexHit(m)
	}
	r.msg.MsgHdr, r.msg.Compress = m.MsgHdr, m.Compress
	r.question[0], r.answer[0] = m.Question[0], dns.Copy(m.Answer[0])
	r.msg.Question, r.msg.Answer = r.question[:], r.answer[:]
	return &r.msg
}

func copyComplexHit(m *dns.Msg) *dns.Msg {
	r := m.Copy()
	// miekg/dns copies the ECS option but shares its address bytes.
	// ecs_handler can expose these through the mutable client response.
	if opt := r.IsEdns0(); opt != nil {
		for _, option := range opt.Option {
			if e, ok := option.(*dns.EDNS0_SUBNET); ok {
				e.Address = bytes.Clone(e.Address)
			}
		}
	}
	return r
}

// getRespFromCache returns the cached response from cache.
// The ttl of returned msg will be changed properly.
// Returned bool indicates whether this response is hit by lazy cache.
// Note: Caller SHOULD change the msg id because it's not same as query's.
func getRespFromCache(msgKey string, backend *cache.Cache[key, *item], lazyCacheEnabled bool, lazyTtl int) (*dns.Msg, bool) {
	// Lookup cache
	v, _, _ := backend.Get(key(msgKey))

	// Cache hit
	if v != nil {
		now := time.Now()

		// Not expired.
		if now.Before(v.expirationTime) {
			r := copyHit(v.resp)
			dnsutils.SubtractTTL(r, uint32(now.Sub(v.storedTime).Seconds()))
			return r, false
		}

		// Msg expired but cache isn't. This is a lazy cache enabled entry.
		// If lazy cache is enabled, return the response.
		if lazyCacheEnabled {
			r := copyHit(v.resp)
			dnsutils.SetTTL(r, uint32(lazyTtl))
			return r, true
		}
	}

	// cache miss
	return nil, false
}

// negativeTTL returns the effective lifetime and whether it was configured.
// The second result matters for legacy dumps without a storage timestamp.
func (a *Args) negativeTTL(rcode int) (time.Duration, bool) {
	switch rcode {
	case dns.RcodeNameError:
		if a.NXDomainTTL == nil {
			return 30 * time.Second, false
		}
		return time.Duration(*a.NXDomainTTL) * time.Second, true
	case dns.RcodeServerFailure:
		if a.ServfailTTL == nil {
			return 5 * time.Second, false
		}
		return time.Duration(*a.ServfailTTL) * time.Second, true
	default:
		return 0, false
	}
}

// A downstream handler can add or change ECS after lookup. Check again
// before storing both foreground answers and background refreshes.
func (c *Cache) saveContextResponse(msgKey string, ctx *query_context.Context) {
	if ctx.ResponseFromECSBranch() {
		return
	}
	opt := ctx.QOpt()
	if (msgKey[0]&ecsBit != 0 || len(opt.Option) != 0) && getMsgKey(ctx.Q()) != msgKey {
		return
	}
	ecs, ok := dnsutils.ECSOption(ctx.UpstreamOpt())
	if !ok {
		return
	}
	if ecs != nil {
		var scratch [18]byte
		subnet := dnsutils.SubnetKey(ecs, &scratch)
		if msgKey[0]&ecsBit == 0 || subnet == nil || !strings.HasPrefix(msgKey[keyHeaderSize:], string(subnet)) {
			return
		}
	}
	c.storeResponse(msgKey, ctx.R(), ecs)
}

func (c *Cache) saveResponse(msgKey string, r *dns.Msg) {
	c.storeResponse(msgKey, r, nil)
}

func (c *Cache) storeResponse(msgKey string, r *dns.Msg, ecs *dns.EDNS0_SUBNET) {
	if r.Truncated {
		return
	}

	var msgTtl time.Duration
	var cacheTtl time.Duration
	switch r.Rcode {
	case dns.RcodeNameError, dns.RcodeServerFailure:
		msgTtl, _ = c.args.negativeTTL(r.Rcode)
		cacheTtl = msgTtl
	case dns.RcodeSuccess:
		minTTL := dnsutils.GetMinimalTTL(r)
		if len(r.Answer) == 0 { // Empty answer. Set ttl between 0~300.
			const maxEmtpyAnswerTtl = 300
			msgTtl = time.Duration(min(minTTL, maxEmtpyAnswerTtl)) * time.Second
			cacheTtl = msgTtl
		} else {
			msgTtl = time.Duration(minTTL) * time.Second
			if c.args.LazyCacheTTL > 0 {
				cacheTtl = time.Duration(c.args.LazyCacheTTL) * time.Second
			} else {
				cacheTtl = msgTtl
			}
		}
	}
	if msgTtl <= 0 || cacheTtl <= 0 {
		return
	}

	now := time.Now()
	v := &item{
		resp:           copyNoOpt(r),
		storedTime:     now,
		expirationTime: now.Add(msgTtl),
	}
	if ecs != nil {
		// Keep only ECS so an enclosing ecs_handler can echo its scope on hits.
		e := *ecs
		e.Address = bytes.Clone(ecs.Address)
		v.resp.SetEdns0(1232, false)
		v.resp.IsEdns0().Option = []dns.EDNS0{&e}
	}
	c.backend.Store(key(msgKey), v, now.Add(cacheTtl))
	c.updatedKey.Add(1)
}

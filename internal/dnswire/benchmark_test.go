package dnswire_test

import (
	"testing"

	"github.com/IrineSistiana/mosdns/v5/internal/dnswire"
	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
	"github.com/IrineSistiana/mosdns/v5/pkg/server"
	"github.com/IrineSistiana/mosdns/v5/pkg/server_handler"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/black_hole"
	"github.com/miekg/dns"
)

func BenchmarkDNS(b *testing.B) {
	entry, err := black_hole.NewBlackHole([]string{"192.0.2.1"})
	if err != nil {
		b.Fatal(err)
	}
	handler := server_handler.NewEntryHandler(server_handler.EntryHandlerOpts{Entry: entry})
	q := new(dns.Msg).SetQuestion("www.Example.org.", dns.TypeA)
	r := entry.Response(q)
	r.Compress = true
	for _, tc := range []struct {
		name string
		msg  *dns.Msg
	}{
		{"Query", q}, {"EDNS", q.Copy().SetEdns0(1232, true)}, {"Reply", r}, {"EDNSReply", r.Copy().SetEdns0(1232, true)},
	} {
		wire, err := tc.msg.Pack()
		if err != nil {
			b.Fatal(err)
		}
		b.Run("Decode"+tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				m, err := dnswire.Unpack(wire)
				if err != nil {
					b.Fatal(err)
				}
				decoded = m
			}
		})
		b.Run("Encode"+tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				buf, err := pool.PackBuffer(tc.msg)
				if err != nil {
					b.Fatal(err)
				}
				pool.ReleaseBuf(buf)
			}
		})
		if tc.msg.Response {
			continue
		}
		b.Run("Handle"+tc.name, func(b *testing.B) {
			b.ReportAllocs()
			ctx := b.Context()
			for b.Loop() {
				m, err := dnswire.Unpack(wire)
				if err != nil {
					b.Fatal(err)
				}
				buf := handler.Handle(ctx, m, server.QueryMeta{FromUDP: true}, pool.PackBuffer)
				if buf == nil {
					b.Fatal("no reply")
				}
				pool.ReleaseBuf(buf)
			}
		})
	}
}

var decoded *dns.Msg

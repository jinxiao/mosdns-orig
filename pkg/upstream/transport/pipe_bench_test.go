package transport

import (
	"context"
	"io"
	"net"
	"testing"

	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
)

// Exchange framed messages with an independently scheduled peer.
func BenchmarkReusePeer(b *testing.B) {
	q := reuseTestQuery(b)
	rt := NewReuseConnTransport(ReuseConnOpts{
		DialContext: func(context.Context) (NetConn, error) {
			conn, peer := net.Pipe()
			go func() {
				defer peer.Close()
				frame := make([]byte, 2+len(q))
				for {
					if _, err := io.ReadFull(peer, frame); err != nil {
						return
					}
					frame[4] |= 0x80
					if _, err := peer.Write(frame); err != nil {
						return
					}
				}
			}()
			return conn, nil
		},
	})
	defer rt.Close()
	b.ReportAllocs()
	for b.Loop() {
		resp, err := rt.ExchangeContext(b.Context(), q)
		if err != nil {
			b.Fatal(err)
		}
		pool.ReleaseBuf(resp)
	}
}

package server

import (
	"net"
	"runtime"

	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
	"github.com/miekg/dns"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// Both x/net IP families use the same socket.Message type.
type udpBatchConn interface {
	ReadBatch([]ipv4.Message, int) (int, error)
	WriteBatch([]ipv4.Message, int) (int, error)
}

func newUDPBatchConn(c *net.UDPConn) udpBatchConn {
	if runtime.GOOS != "linux" {
		return nil
	}
	if c.LocalAddr().(*net.UDPAddr).IP.To4() != nil {
		return ipv4.NewPacketConn(c)
	}
	return ipv6.NewPacketConn(c)
}

type udpReadSlots []ipv4.Message

func newUDPReadSlots(size int, oob bool) udpReadSlots {
	// Keep full-size slots so enabling batching never truncates DNS.
	msgs := make(udpReadSlots, size)
	for i := range msgs {
		msgs[i].Buffers = [][]byte{make([]byte, dns.MaxMsgSize)}
		if oob {
			msgs[i].OOB = make([]byte, 1024)
		}
	}
	return msgs
}

// ReadBatch uses recvmmsg on the nonblocking socket. It waits for the first
// packet only. Singletons can skip the writer goroutine as well.
func (msgs udpReadSlots) read(c udpBatchConn, s *udpServer) (int, error) {
	n, err := c.ReadBatch(msgs, 0)
	if err != nil {
		return 0, err
	}
	for i := range n {
		m := &msgs[i]
		addr := m.Addr.(*net.UDPAddr)
		peer := udpPeer{addr: addr.AddrPort()}
		if n > 1 {
			peer.batchAddr = addr
		}
		s.dispatch(m.Buffers[0][:m.N], m.OOB[:m.NN], peer)
	}
	return n, nil
}

func (s *udpServer) writeBatches(c udpBatchConn, size int) {
	msgs := make([]ipv4.Message, size)
	pending := make([]udpReply, size)
	for i := range msgs {
		msgs[i].Buffers = make([][]byte, 1)
	}
	for first := range s.replies {
		pending[0] = first
		// Drain only replies already available, without a timer or a dependency
		// on the other queries in a read batch.
		n := 1 + min(len(s.replies), size-1)
		for i := 1; i < n; i++ {
			pending[i] = <-s.replies
		}
		sent := 0
		if n > 1 {
			for i, r := range pending[:n] {
				msgs[i].Buffers[0] = *r.payload
				msgs[i].Addr = r.peer.batchAddr
				msgs[i].OOB = r.peer.oob
			}
			// sendmmsg may report a successful prefix, or -1 on syscall error.
			// Send the unsent suffix individually so one bad peer cannot block it.
			count, _ := c.WriteBatch(msgs[:n], 0)
			sent = max(0, count)
		}
		for i, r := range pending[:n] {
			if i >= sent {
				s.writeOne(r)
			}
			pool.ReleaseBuf(r.payload)
			msgs[i].Buffers[0] = nil
			msgs[i].Addr = nil
			msgs[i].OOB = nil
			pending[i] = udpReply{}
		}
	}
}

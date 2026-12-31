// Loopback-only DoQ and HTTP/3 responder for Rust client interoperability tests.
package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func main() {
	cert, err := tls.LoadX509KeyPair(os.Args[1], os.Args[2])
	if err != nil {
		log.Fatal(err)
	}
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	if len(os.Args) > 3 {
		serveDoQ(conn, cert)
		return
	}
	listener, err := quic.Listen(conn, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h3"}, MinVersion: tls.VersionTLS13}, nil)
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()
	fmt.Println(conn.LocalAddr())
	for {
		c, err := listener.Accept(context.Background())
		if err != nil {
			log.Fatal(err)
		}
		server := new(http3.Server)
		server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			values := r.URL.Query()
			wire, err := base64.RawURLEncoding.DecodeString(values.Get("dns"))
			var m dns.Msg
			if r.ProtoMajor != 3 || r.Method != "GET" || r.Header.Get("Accept") != "application/dns-message" ||
				r.TLS.ServerName != "resolver.test" || values.Get("extra") != "yes" ||
				len(values["dns"]) != 1 || err != nil || m.Unpack(wire) != nil || m.Id != 0 || len(m.Question) != 1 {
				http.Error(w, "bad request", 400)
				return
			}
			path := "/dns-query"
			if m.Question[0].Name == "path.test." {
				path = "/%E6%9C%8D%E5%8A%A1%20dns"
			}
			if r.URL.EscapedPath() != path {
				http.Error(w, "bad path", 400)
				return
			}
			if m.Question[0].Name == "fail.test." {
				http.Error(w, "private", 503)
				return
			}
			if m.Question[0].Name == "retire.test." {
				// GOAWAY on a still-live connection, before the last reply.
				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
					defer cancel()
					_ = server.Shutdown(ctx)
				}()
				time.Sleep(75 * time.Millisecond)
			}
			var result dns.Msg
			result.SetReply(&m)
			result.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: m.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 40)}}
			packet, err := result.Pack()
			if err != nil {
				http.Error(w, "packing failed", 500)
				return
			}
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(packet)
		})
		go server.ServeQUICConn(c)
	}
}

// Hold one stream open to exercise credit exhaustion and STOP_SENDING codes.
func serveDoQ(conn net.PacketConn, cert tls.Certificate) {
	listener, err := quic.Listen(conn, &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		if previous := closing.Swap(nil); previous != nil {
			_ = previous.CloseWithError(0, "")
			time.Sleep(70 * time.Millisecond)
		}
		return &cert, nil
	}, NextProtos: []string{"doq"}, MinVersion: tls.VersionTLS13}, &quic.Config{MaxIncomingStreams: 1})
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()
	fmt.Println(conn.LocalAddr())
	for {
		c, err := listener.Accept(context.Background())
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			for {
				s, err := c.AcceptStream(context.Background())
				if err != nil {
					return
				}
				go answerDoQ(c, s)
			}
		}()
	}
}

var closing atomic.Pointer[quic.Conn]
var reset atomic.Bool

func answerDoQ(c *quic.Conn, s *quic.Stream) {
	defer s.Close()
	data, err := io.ReadAll(io.LimitReader(s, 65538))
	var m dns.Msg
	if err != nil || len(data) < 14 || int(binary.BigEndian.Uint16(data)) != len(data)-2 || m.Unpack(data[2:]) != nil || m.Id != 0 || len(m.Question) != 1 {
		return
	}
	name := m.Question[0].Name
	if name == "hold." {
		closing.Store(c)
		fmt.Println("hold")
		<-c.Context().Done()
		return
	}
	if name == "reset." && s.StreamID() == 0 && !reset.Load() {
		fmt.Println("new")
	} else if name == "reset." && !reset.Swap(true) {
		s.CancelWrite(1)
		select {
		case <-c.Context().Done():
			fmt.Println("retired")
		case <-time.After(3 * time.Second):
		}
		return
	}
	if name == "slow." {
		fmt.Println("slow")
	} else {
		data[4] |= 128
		if name == "bad." {
			data[3] = 1
		}
		if _, err := s.Write(data); err != nil {
			return
		}
		if name != "bad." {
			return
		}
	}
	select {
	case <-s.Context().Done():
		var e *quic.StreamError
		if errors.As(context.Cause(s.Context()), &e) {
			fmt.Printf("%s %d\n", name, e.ErrorCode)
		}
	case <-time.After(3 * time.Second):
	}
}

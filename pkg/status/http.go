package status

import (
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"mime"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/go-chi/chi/v5"
	"github.com/miekg/dns"
	"go.uber.org/zap"
	"golang.org/x/net/idna"
)

//go:embed web/*
var assets embed.FS

func (s *Service) Mount(mux *chi.Mux) {
	g := s.graph()
	graph, _ := json.Marshal(g)
	mux.Group(func(r chi.Router) {
		r.Use(http.NewCrossOriginProtection().Handler)
		r.Use(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				h := w.Header()
				h.Set("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
				h.Set("X-Content-Type-Options", "nosniff")
				h.Set("Cache-Control", "no-store")
				h.Set("Referrer-Policy", "no-referrer")
				next.ServeHTTP(w, req)
			})
		})
		for path, file := range map[string]string{
			"/status":           "index.html",
			"/status/":          "index.html",
			"/status/app.js":    "app.js",
			"/status/auth.js":   "auth.js",
			"/status/cache.js":  "cache.js",
			"/status/flow.js":   "flow.js",
			"/status/style.css": "style.css",
		} {
			r.Get(path, func(w http.ResponseWriter, r *http.Request) { http.ServeFileFS(w, r, assets, "web/"+file) })
		}
		r.Get("/status/graph", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Write(graph)
		})
		r.Get("/status/upstreams", s.upstreams(g.forward))
		r.Post("/status/trace", s.trace)
	})
}

type upstreamRow struct {
	Plugin  string `json:"plugin"`
	Index   int    `json:"index"`
	Tag     string `json:"tag,omitempty"`
	Address string `json:"address,omitempty"`
	UpstreamStats
	TimeoutRate float64 `json:"timeoutRate"`
}

func (s *Service) upstreams(visible upstreamSelection) http.HandlerFunc {
	groups := slices.Sorted(maps.Keys(visible))
	return func(w http.ResponseWriter, r *http.Request) {
		rows := make([]upstreamRow, 0)
		for _, group := range groups {
			p := s.plugins[group]
			for i, tag := range p.Upstreams {
				if selected := visible[group]; selected != nil && !selected[tag] {
					continue
				}
				row := upstreamRow{Plugin: group, Index: i, Tag: tag, UpstreamStats: p.UpstreamStats(i)}
				if s.details && i < len(p.Endpoints) {
					row.Address = p.Endpoints[i].Address
				}
				if row.Queries > 0 {
					row.TimeoutRate = float64(row.Timeouts) / float64(row.Queries)
				}
				rows = append(rows, row)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(rows)
	}
}

type query struct {
	Entry int    `json:"entry"`
	Name  string `json:"name"`
	Type  string `json:"type"`
}

type record struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	TTL   uint32 `json:"ttl"`
	Value string `json:"value"`
}

type result struct {
	Type      string                       `json:"type"`
	Source    query_context.ResponseSource `json:"source"`
	Records   []record                     `json:"records"`
	Name      string                       `json:"name"`
	Rcode     string                       `json:"rcode"`
	Elapsed   float64                      `json:"elapsedMs"`
	Answers   []string                     `json:"answers"`
	Events    []event                      `json:"events"`
	Truncated bool                         `json:"truncated"`
}

func domainName(input string) string {
	name, err := idna.Lookup.ToASCII(strings.TrimSpace(input))
	if err != nil {
		return ""
	}
	name = strings.TrimSuffix(name, ".")
	if len(name) == 0 || len(name) > 253 {
		return ""
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return ""
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			return ""
		}
	}
	return name + "."
}

func (s *Service) trace(w http.ResponseWriter, r *http.Request) {
	if typ, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); typ != "application/json" {
		http.Error(w, "请使用 JSON 请求", http.StatusUnsupportedMediaType)
		return
	}
	q := query{Entry: -1}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	dec.DisallowUnknownFields()
	if dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF || q.Entry < 0 || q.Entry >= len(s.entries) {
		http.Error(w, "无效的请求或解析入口，请刷新页面", http.StatusBadRequest)
		return
	}
	name := domainName(q.Name)
	if q.Type == "" {
		q.Type = "A"
	}
	if name == "" || (q.Type != "A" && q.Type != "AAAA" && q.Type != "CNAME" && q.Type != "NS") {
		http.Error(w, "请输入有效的域名，并选择 A、AAAA、CNAME 或 NS", http.StatusBadRequest)
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		http.Error(w, "当前追踪请求过多，请稍后重试", http.StatusTooManyRequests)
		return
	}
	e := s.entries[q.Entry]
	remote, _ := netip.ParseAddrPort(r.RemoteAddr)
	meta := query_context.ServerMeta{ClientAddr: remote.Addr().Unmap(), FromUDP: s.plugins[e.Server].Type == "udp_server"}
	log := new(recorder)
	msg := new(dns.Msg).SetQuestion(name, dns.StringToType[q.Type])
	qCtx := query_context.NewContext(msg)
	qCtx.ServerMeta = meta
	qCtx.EnableTrace(zap.New(log))
	qCtx.TrackResponseSource = true
	start := time.Now()
	resp := e.resolve(r.Context(), qCtx)
	out := result{
		Name:      name,
		Type:      q.Type,
		Source:    qCtx.ResponseSource(),
		Records:   []record{},
		Elapsed:   float64(time.Since(start)) / float64(time.Millisecond),
		Rcode:     dns.RcodeToString[resp.Rcode],
		Truncated: resp.Truncated,
	}
	// The entry handler can synthesize SERVFAIL or REFUSED instead of
	// returning the response previously installed by a plugin.
	if resp != qCtx.R() {
		out.Source = query_context.ResponseSource{Kind: "entry"}
	} else if !s.details {
		out.Source.Address = ""
	}
	if out.Rcode == "" {
		out.Rcode = fmt.Sprint(resp.Rcode)
	}
	events, overflow := log.finish()
	out.Events = events
	out.Truncated = out.Truncated || overflow
	for _, rr := range resp.Answer {
		var value string
		switch a := rr.(type) {
		case *dns.A:
			value = a.A.String()
		case *dns.AAAA:
			value = a.AAAA.String()
		case *dns.CNAME:
			value = a.Target
		case *dns.NS:
			value = a.Ns
		default:
			continue
		}
		if len(out.Records) >= 32 {
			out.Truncated = true
			break
		}
		h := rr.Header()
		out.Records = append(out.Records, record{Name: h.Name, Type: dns.TypeToString[h.Rrtype], TTL: h.Ttl, Value: value})
		out.Answers = append(out.Answers, value)
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

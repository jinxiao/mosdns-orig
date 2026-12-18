package dnsutils

import (
	"strings"

	"github.com/miekg/dns"
)

// MatchesReply verifies the single question before a reply is used or cached.
// On the usual path both names are identical. The wire decoder escapes
// non-ASCII octets, so only DNS's ASCII case folding is needed here.
func MatchesReply(r *dns.Msg, id uint16, opcode int, q dns.Question) bool {
	if !r.Response || r.Id != id || r.Opcode != opcode || len(r.Question) != 1 {
		return false
	}
	got := r.Question[0]
	return got.Qtype == q.Qtype && got.Qclass == q.Qclass && (got.Name == q.Name || strings.EqualFold(got.Name, q.Name))
}

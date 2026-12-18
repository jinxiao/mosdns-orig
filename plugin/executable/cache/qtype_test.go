package cache

import (
	"bytes"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestCacheKeyQType(t *testing.T) {
	q := new(dns.Msg).SetQuestion("example.test.", dns.TypeA)
	require.Equal(t, "\x08\x00\x01\x00\x01example.test.", getMsgKey(q))
	for _, typ := range []uint16{dns.TypeCAA, dns.TypeURI, 0xff01, 0xffff} {
		q.Question[0].Qtype = typ
		k := getMsgKey(q)
		q.Question[0].Qtype = typ & 0xff
		require.NotEqual(t, getMsgKey(q), k)
	}
}

func TestCacheQTypeRestore(t *testing.T) {
	c := NewCache(&Args{}, Opts{})
	defer c.Close()
	now := time.Now()
	expires := now.Add(time.Hour)
	store := func(name string, stored, actual uint16) string {
		q := new(dns.Msg).SetQuestion(name, stored)
		k := getMsgKey(q)
		q.Question[0].Qtype = actual
		resp := new(dns.Msg).SetRcode(q, dns.RcodeNameError)
		c.backend.Store(key(k), &item{resp: resp, storedTime: now, expirationTime: expires}, expires)
		return k
	}
	// Old dumps encoded CAA with the key for A.
	old := store("old.test.", dns.TypeA, dns.TypeCAA)
	a := store("example.test.", dns.TypeA, dns.TypeA)
	caa := store("example.test.", dns.TypeCAA, dns.TypeCAA)
	var buf bytes.Buffer
	_, err := c.writeDump(&buf)
	require.NoError(t, err)
	restored := NewCache(&Args{}, Opts{})
	defer restored.Close()
	_, err = restored.readDump(&buf)
	require.NoError(t, err)
	_, _, ok := restored.backend.Get(key(old))
	require.False(t, ok)
	for k, typ := range map[string]uint16{a: dns.TypeA, caa: dns.TypeCAA} {
		v, _, ok := restored.backend.Get(key(k))
		require.True(t, ok)
		require.Equal(t, typ, v.resp.Question[0].Qtype)
	}
}

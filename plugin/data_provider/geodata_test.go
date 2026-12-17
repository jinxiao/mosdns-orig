package data_provider_test

import (
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/plugin/data_provider/domain_set"
	"github.com/IrineSistiana/mosdns/v5/plugin/data_provider/geodata"
	"github.com/IrineSistiana/mosdns/v5/plugin/data_provider/ip_set"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
)

// Construct tiny wire-format fixtures without downloading third-party databases.
func message(n protowire.Number, value []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(nil, n, protowire.BytesType), value)
}

func number(n protowire.Number, value uint64) []byte {
	return protowire.AppendVarint(protowire.AppendTag(nil, n, protowire.VarintType), value)
}

func group(code string, rules ...[]byte) []byte {
	var data []byte
	for _, rule := range rules {
		data = append(data, message(2, rule)...)
	}
	// Deliberately encode country_code last.
	return message(1, append(data, message(1, []byte(code))...))
}

func site(kind uint64, value string, attrs ...string) []byte {
	var data []byte
	if kind != 0 {
		data = number(1, kind)
	}
	data = append(data, message(2, []byte(value))...)
	for _, a := range attrs {
		data = append(data, message(3, message(1, []byte(a)))...)
	}
	return data
}

func network(addr string, prefix uint64) []byte {
	return append(message(1, netip.MustParseAddr(addr).AsSlice()), number(2, prefix)...)
}

func TestGeoSite(t *testing.T) {
	dir := t.TempDir()
	file, text := filepath.Join(dir, "sites.dat"), filepath.Join(dir, "sites.txt")
	writeRules(t, text, "text.test")
	data := group("EXAMPLE",
		site(0, "needle", "cn"),
		site(1, "^x[0-9]+[.]test$", "CN"),
		site(2, "suffix.test", "cn"),
		site(3, "exact.test", "cn"),
		site(3, "omit.test", "cn", "ads"),
		site(3, "noattr.test"))
	data = append(data, group("geolocation-!cn", site(3, "other.test"))...)
	data = append(data, group("unused", site(2, "unused.test"))...)
	require.NoError(t, os.WriteFile(file, data, 0600))
	set, err := domain_set.NewDomainSet(nil, &domain_set.Args{
		Exps: []string{"full:inline.test"}, Files: []string{text},
		GeoSite: []geodata.Source{{File: file, Tags: []string{"example@CN@!ads", "geolocation-!cn"}}},
	})
	require.NoError(t, err)
	defer set.Close()
	for name, want := range map[string]bool{
		"a-needle.test": true, "x12.test": true, "ax12.test": false,
		"SUFFIX.test.": true, "a.suffix.test": true, "notsuffix.test": false,
		"exact.test": true, "a.exact.test": false, "omit.test": false,
		"noattr.test": false, "other.test": true, "unused.test": false,
		"inline.test": true, "text.test": true,
	} {
		_, ok := set.Match(name)
		require.Equal(t, want, ok, name)
	}
}

func TestGeoIPAutoReload(t *testing.T) {
	file := filepath.Join(t.TempDir(), "ip.dat")
	data := group("CN", network("192.0.2.0", 24), network("2001:db8::", 32))
	data = append(data, group("other", network("198.51.100.0", 24))...)
	require.NoError(t, os.WriteFile(file, data, 0600))
	synctest.Test(t, func(t *testing.T) {
		m := coremain.NewTestMosdnsWithPlugins(nil)
		plugin, err := ip_set.Init(coremain.NewBP("ips", m), &ip_set.Args{
			IPs: []string{"127.0.0.1"}, GeoIP: []geodata.Source{{File: file, Tags: []string{"cn"}}},
			AutoReload: true, ReloadInterval: 1,
		})
		require.NoError(t, err)
		set := plugin.(*ip_set.IPSet)
		defer set.Close()
		matcher := set.GetIPMatcher()
		check := func(addr string, want bool) {
			t.Helper()
			require.Equal(t, want, matcher.Match(netip.MustParseAddr(addr)), addr)
		}
		tick := func(data []byte) {
			t.Helper()
			require.NoError(t, os.WriteFile(file, data, 0600))
			time.Sleep(time.Second)
			synctest.Wait()
		}
		synctest.Wait()
		check("192.0.2.1", true)
		check("2001:db8::dead", true)
		check("2001:db9::1", false)
		check("198.51.100.1", false)
		tick(group("cn", network("192.0.2.0", 33)))
		check("192.0.2.1", true)
		tick(group("cn", network("203.0.113.0", 24)))
		check("192.0.2.1", false)
		check("203.0.113.42", true)
		check("127.0.0.1", true)
	})
}

func TestGeoSiteManualReload(t *testing.T) {
	file := filepath.Join(t.TempDir(), "sites.dat")
	old := group("cn", site(2, "old.test"))
	next := group("cn", site(2, "new.test"))
	require.NoError(t, os.WriteFile(file, old, 0600))
	m := coremain.NewTestMosdnsWithPlugins(nil)
	plugin, err := domain_set.Init(coremain.NewBP("sites", m), &domain_set.Args{
		GeoSite: []geodata.Source{{File: file, Tags: []string{"cn"}}}, ManualReload: true,
	})
	require.NoError(t, err)
	set := plugin.(*domain_set.DomainSet)
	defer set.Close()
	matcher := set.GetDomainMatcher()
	for _, bad := range [][]byte{group("other", site(2, "new.test")), append(next, 0x0a, 0x80), group("cn", site(1, "["))} {
		require.NoError(t, os.WriteFile(file, bad, 0600))
		reload(t, m, "sites", http.StatusInternalServerError)
		_, ok := matcher.Match("old.test")
		require.True(t, ok)
		_, ok = matcher.Match("new.test")
		require.False(t, ok)
	}
	require.NoError(t, os.WriteFile(file, next, 0600))
	reload(t, m, "sites", http.StatusNoContent)
	_, ok := matcher.Match("new.test")
	require.True(t, ok)
	_, ok = matcher.Match("old.test")
	require.False(t, ok)
}

func TestInvalidGeodata(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.dat")
	sites := group("cn", site(2, "example.test"))
	ips := group("cn", network("::", 0))
	for _, tc := range []struct {
		ip           bool
		data         []byte
		tag, problem string
	}{
		{false, sites, "", "invalid tag"},
		{false, sites, "cn@!", "invalid attribute"},
		{false, sites, "missing", "missing"},
		{false, sites, "cn@ads", "cn@ads"},
		{false, nil, "cn", "cn"},
		{false, []byte{10, 255, 255, 255, 255, 15}, "cn", "length"},
		{false, group("cn", site(4, "bad")), "cn", "type"},
		{false, group("cn", site(2, ".")), "cn", "empty domain"},
		{false, ips, "cn", "domain type"},
		{true, sites, "cn", "IP address"},
		{true, ips, "cn@ads", "attribute"},
		{true, group("cn", network("::", 129)), "cn", "CIDR"},
		{true, group("cn", network("192.0.2.1", 1<<32)), "cn", "CIDR"},
		{true, message(1, append(message(1, []byte("cn")), number(3, 1)...)), "cn", "inverse_match"},
	} {
		require.NoError(t, os.WriteFile(path, tc.data, 0600))
		source := []geodata.Source{{File: path, Tags: []string{tc.tag}}}
		var err error
		if tc.ip {
			_, err = ip_set.NewIPSet(nil, &ip_set.Args{GeoIP: source})
		} else {
			_, err = domain_set.NewDomainSet(nil, &domain_set.Args{GeoSite: source})
		}
		require.ErrorContains(t, err, path)
		require.ErrorContains(t, err, tc.problem)
	}
}

func TestGeoIPFamilies(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.dat")
	data := group("v6", message(1, netip.IPv6Unspecified().AsSlice()))
	data = append(data, group("v4", network("192.0.2.0", 24))...)
	require.NoError(t, os.WriteFile(path, data, 0600))
	set, err := ip_set.NewIPSet(nil, &ip_set.Args{GeoIP: []geodata.Source{{File: path, Tags: []string{"v6", "v4"}}}})
	require.NoError(t, err)
	defer set.Close()
	require.True(t, set.Match(netip.MustParseAddr("2001:db8::1")))
	require.True(t, set.Match(netip.MustParseAddr("::ffff:192.0.2.1")))
	require.False(t, set.Match(netip.MustParseAddr("203.0.113.1")))
}

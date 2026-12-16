package data_provider_test

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/plugin/data_provider/domain_set"
	"github.com/IrineSistiana/mosdns/v5/plugin/data_provider/ip_set"
	"github.com/stretchr/testify/require"
)

func writeRules(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(content), 0600))
}

func reload(t *testing.T, m *coremain.Mosdns, tag string, code int) {
	t.Helper()
	w := httptest.NewRecorder()
	m.GetAPIRouter().ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/plugins/"+tag+"/reload", nil))
	require.Equal(t, code, w.Code)
}

func TestManualDomainReload(t *testing.T) {
	dir := t.TempDir()
	first, second := filepath.Join(dir, "first"), filepath.Join(dir, "second")
	writeRules(t, first, "")
	writeRules(t, second, "")
	plugins := make(map[string]any)
	m := coremain.NewTestMosdnsWithPlugins(plugins)
	set, err := domain_set.Init(coremain.NewBP("source", m), &domain_set.Args{
		Files: []string{first, second}, ManualReload: true,
	})
	require.NoError(t, err)
	defer set.(*domain_set.DomainSet).Close()
	plugins["source"] = set
	group, err := domain_set.NewDomainSet(coremain.NewBP("group", m), &domain_set.Args{Sets: []string{"source"}})
	require.NoError(t, err)
	// Keep the same reference a qname matcher would have taken at startup.
	matcher := group.GetDomainMatcher()
	check := func(name string, want bool) {
		t.Helper()
		_, got := matcher.Match(name)
		require.Equal(t, want, got, name)
	}
	check("old.test", false)
	writeRules(t, first, "old.test")
	reload(t, m, "source", http.StatusNoContent)
	check("old.test", true)

	writeRules(t, first, "new.test")
	writeRules(t, second, "regexp:[")
	reload(t, m, "source", http.StatusInternalServerError)
	check("old.test", true)
	check("new.test", false)
	writeRules(t, second, "second.test")
	reload(t, m, "source", http.StatusNoContent)
	check("old.test", false)
	check("new.test", true)
	check("second.test", true)
}

func TestAutoReloadIPSet(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ips")
	writeRules(t, path, "192.0.2.0/24")
	synctest.Test(t, func(t *testing.T) {
		m := coremain.NewTestMosdnsWithPlugins(nil)
		plugin, err := ip_set.Init(coremain.NewBP("ips", m), &ip_set.Args{
			Files: []string{path}, AutoReload: true, ReloadInterval: 2, IPs: []string{"127.0.0.1"},
		})
		require.NoError(t, err)
		set := plugin.(*ip_set.IPSet)
		defer set.Close()
		matcher := set.GetIPMatcher()
		old := netip.MustParseAddr("192.0.2.5")
		next := netip.MustParseAddr("2001:db8::1")
		tick := func() {
			time.Sleep(2 * time.Second)
			synctest.Wait()
		}
		synctest.Wait()
		reload(t, m, "ips", http.StatusNotFound)
		writeRules(t, path, "invalid")
		tick()
		require.True(t, matcher.Match(old))
		require.NoError(t, os.Remove(path))
		tick()
		require.True(t, matcher.Match(old))
		writeRules(t, path, "2001:db8::/32")
		require.False(t, matcher.Match(next))
		tick()
		require.False(t, matcher.Match(old))
		require.True(t, matcher.Match(next))
		require.True(t, matcher.Match(netip.MustParseAddr("127.0.0.1")))
		require.NoError(t, set.Close())
		writeRules(t, path, "")
		tick()
		require.True(t, matcher.Match(next))
	})
}

func TestConcurrentIPReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ips")
	writeRules(t, path, "192.0.2.1")
	m := coremain.NewTestMosdnsWithPlugins(nil)
	plugin, err := ip_set.Init(coremain.NewBP("ips", m), &ip_set.Args{
		Files: []string{path}, ManualReload: true,
	})
	require.NoError(t, err)
	set := plugin.(*ip_set.IPSet)
	defer set.Close()
	matcher := set.GetIPMatcher()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		addr := netip.MustParseAddr("192.0.2.1")
		for {
			select {
			case <-stop:
				return
			default:
				if !matcher.Match(addr) {
					t.Error("reader observed incomplete IP list")
					return
				}
			}
		}
	})
	defer wg.Wait()
	defer close(stop)
	for i := 0; i < 20; i++ {
		writeRules(t, path, []string{"192.0.2.1", "203.0.113.2\n192.0.2.0/24"}[i%2])
		reload(t, m, "ips", http.StatusNoContent)
	}
}

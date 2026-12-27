package tools

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	_ "github.com/IrineSistiana/mosdns/v5/plugin"
)

func writeConfigFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestCheckOffline(t *testing.T) {
	t.Chdir(t.TempDir())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	writeConfigFile(t, "names.txt", "domain:example.com\n")
	writeConfigFile(t, "ips.txt", "192.0.2.0/24\n")
	writeConfigFile(t, "sets.yaml", `plugins:
  - {tag: names, type: domain_set, args: {files: [names.txt]}}
  - {tag: clients, type: ip_set, args: {files: [ips.txt]}}
`)
	writeConfigFile(t, "rules.yaml", `include: [sets.yaml]
plugins:
  - tag: resolve
    type: forward
    args:
      strategy: round_robin
      timeout_ms: 1800
      retries: 1
      health_check: {enabled: true, failure_threshold: 2, interval_ms: 1000, timeout_ms: 500, domain: probe.test}
      upstreams:
        - {tag: primary, addr: "h3://dns.invalid/dns-query"}
        - {tag: backup, addr: "quic://dns.invalid"}
  - tag: first
    type: sequence
    args:
      - matches: ["qname $names &names.txt", "!client_ip $clients"]
        exec: "$resolve primary"
      - exec: forward tls://dns.invalid
  - {tag: choice, type: fallback, args: {primary: first, secondary: resolve}}
`)
	writeConfigFile(t, "config.yaml", fmt.Sprintf(`log: {file: log.txt}
api: {http: "%[1]s"}
include: [rules.yaml]
plugins:
  - {tag: saved, type: cache, args: {dump_file: dump.bin}}
  - tag: main
    type: sequence
    args:
      - exec: "$saved"
      - exec: jump first
      - exec: "$choice"
      - exec: "$_sleep_500ms"
      - exec: ipset test,inet,32
      - exec: nftset inet,table,test,ipv4_addr,32
  - {type: tcp_server, args: {entry: main, listen: "%[1]s"}}
  - {type: http_server, args: {listen: "%[1]s", entries: [{exec: main, path: /dns-query}]}}
`, ln.Addr()))
	cmd := newCheckCmd()
	out := new(bytes.Buffer)
	cmd.SetOut(out)
	cmd.SetArgs([]string{"-c", "config.yaml"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "configuration OK") {
		t.Fatalf("unexpected output: %s", out)
	}
	for _, path := range []string{"log.txt", "dump.bin"} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("unexpected file %s: %v", path, err)
		}
	}
}

func TestCheckErrors(t *testing.T) {
	t.Chdir(t.TempDir())
	writeConfigFile(t, "config.yaml", "include: [child.yaml]\n")
	writeConfigFile(t, "bad.txt", "regexp:[\n")
	for _, tc := range []struct{ name, plugins, want string }{
		{"unknown", "type: unknown", "plugin type unknown"},
		{"unknown parameter", "type: cache, args: {typo: 1}", "typo"},
		{"bad parameter", "type: rate_limiter, args: {mask4: 47}", "mask4"},
		{"bad domain file", "type: domain_set, args: {files: [bad.txt]}", "bad.txt"},
		{"bad IP file", "type: ip_set, args: {files: [bad.txt]}", "bad.txt"},
		{"missing hosts", "type: hosts, args: {files: [missing.txt]}", "missing.txt"},
		{"missing inline file", "type: sequence, args: [{matches: 'qname &missing.txt', exec: accept}]", "missing.txt"},
		{"wrong reference type", "type: sequence, args: [{matches: 'qname $prior', exec: accept}]", "domain set prior"},
		{"forward reference", "type: sequence, args: [{exec: '$later'}]", "executable later"},
		{"unknown matcher", "type: sequence, args: [{matches: typo, exec: accept}]", "matcher type typo"},
		{"unknown action", "type: sequence, args: [{exec: typo}]", "executable type typo"},
		{"bad jump", "type: sequence, args: [{exec: jump prior}]", "jump target prior"},
		{"bad fallback", "type: fallback, args: {primary: prior, secondary: missing}", "secondary executable missing"},
		{"bad inline forward", "type: sequence, args: [{exec: forward bogus://dns.invalid}]", "protocol"},
		{"bad upstream tag", "type: sequence, args: [{exec: '$prior missing'}]", "tag missing"},
		{"bad forward policy", "type: forward, args: {strategy: round_robin, concurrent: 2, upstreams: [{addr: '192.0.2.1'}]}", "round_robin"},
		{"bad probe interval", "type: forward, args: {health_check: {enabled: true, interval_ms: 1}, upstreams: [{addr: '192.0.2.1'}]}", "interval_ms"},
		{"missing upstream", "type: forward, args: {}", "no upstream"},
		{"bad upstream port", "type: forward, args: {upstreams: [{addr: '1.1.1.1:65536'}]}", "invalid port"},
		{"bad UDP batch size", "type: udp_server, args: {entry: prior, batch_size: 33}", "batch_size"},
		{"bad UDP limit", "type: udp_server, args: {entry: prior, max_concurrent: -1}", "max_concurrent"},
		{"bad UDP entry", "type: udp_server, args: {entry: absent}", "tag absent"},
		{"bad TCP address", "type: tcp_server, args: {entry: prior, listen: ':99999'}", "listen port"},
		{"bad HTTP entry", "type: http_server, args: {entries: [{path: /, exec: absent}]}", "tag absent"},
		{"invalid HTTP pattern", "type: http_server, args: {entries: [{path: dns-query, exec: prior}]}", "entry #0"},
		{"duplicate HTTP pattern", "type: http_server, args: {entries: [{path: /dns, exec: prior}, {path: /dns, exec: prior}]}", "entry #1"},
		{"conflicting HTTP patterns", "type: http_server, args: {entries: [{path: '/{x}/dns', exec: prior}, {path: '/dns/{x}', exec: prior}]}", "entry #1"},
		{"bad QUIC cert", "type: quic_server, args: {entry: prior}", "certificate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeConfigFile(t, "child.yaml", fmt.Sprintf(`plugins:
  - {tag: prior, type: forward, args: {upstreams: [{addr: '192.0.2.1'}]}}
  - {tag: subject, %s}
  - {tag: later, type: sleep}
`, tc.plugins))
			err := coremain.CheckConfig("config.yaml", checkPlugin)
			for _, want := range []string{"config.yaml", "child.yaml", "#1 subject", tc.want} {
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("expected %q in %v", want, err)
				}
			}
		})
	}
}

func TestCheckConfig(t *testing.T) {
	t.Chdir(t.TempDir())
	writeConfigFile(t, "child.yaml", "plugins: [{tag: dup, type: sleep}]")
	for _, tc := range []struct{ config, want string }{
		{"include: [child.yaml]\nplugins: [{tag: dup, type: sleep}]", "duplicated plugin tag dup"},
		{"plugins: [{tag: _sleep_500ms, type: sleep}]", "duplicated plugin tag _sleep_500ms"},
		{"log: {level: invalid}", "invalid log level"},
		{"plugins: [", "config.yaml"},
		{"include: [missing.yaml]", "missing.yaml"},
		{"include: [config.yaml]", "maximum include depth"},
	} {
		writeConfigFile(t, "config.yaml", tc.config)
		if err := coremain.CheckConfig("", checkPlugin); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("expected %q in %v", tc.want, err)
		}
	}
}

func TestCheckDialAddresses(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, tc := range []struct {
		value string
		valid bool
	}{
		{"192.0.2.1", true},
		{"resolver.test", true},
		{"'192.0.2.1, 2001:db8::1'", true},
		{"['192.0.2.1:443','[2001:db8::1]:443']", true},
		{"[]", false},
		{"['192.0.2.1','bad']", false},
		{"'192.0.2.1,'", false},
	} {
		writeConfigFile(t, "config.yaml", fmt.Sprintf(`plugins:
  - tag: upstream
    type: forward
    args:
      upstreams:
        - tag: dns
          addr: https://resolver.test/dns-query
          dial_addr: %s
  - type: sequence
    args:
      - exec: $upstream dns
`, tc.value))
		err := coremain.CheckConfig("config.yaml", checkPlugin)
		if tc.valid && err != nil || !tc.valid && (err == nil || !strings.Contains(err.Error(), "dial_addr")) {
			t.Errorf("dial_addr %s: got %v", tc.value, err)
		}
	}
}

package tools

import (
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/plugin/data_provider/domain_set"
	"github.com/IrineSistiana/mosdns/v5/plugin/data_provider/ip_set"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/arbitrary"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/cache"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/ecs_handler"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/forward"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/hosts"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/ipset"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/nftset"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/rate_limiter"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/redirect"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/reverse_lookup"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence/fallback"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sleep"
	http_server "github.com/IrineSistiana/mosdns/v5/plugin/server/http_server"
	"github.com/IrineSistiana/mosdns/v5/plugin/server/quic_server"
	"github.com/IrineSistiana/mosdns/v5/plugin/server/server_utils"
	"github.com/IrineSistiana/mosdns/v5/plugin/server/tcp_server"
	"github.com/IrineSistiana/mosdns/v5/plugin/server/udp_server"
	"github.com/spf13/cobra"
)

func newCheckCmd() *cobra.Command {
	var path string
	cmd := &cobra.Command{
		Use:           "check",
		Short:         "Check a configuration offline without starting mosdns.",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := coremain.CheckConfig(path, checkPlugin); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), "configuration OK")
			return nil
		},
	}
	cmd.Flags().StringVarP(&path, "config", "c", "", "configuration file (default: config in current directory)")
	return cmd
}

// Retain the correct interfaces for subsequent references. Only call constructors
// that parse local data without starting services, cache workers or transports.
func checkPlugin(bp *coremain.BP, args any) (any, error) {
	if v, ok := args.(interface{ Validate() error }); ok {
		if err := v.Validate(); err != nil {
			return nil, err
		}
	}
	switch a := args.(type) {
	case *domain_set.Args:
		return domain_set.NewDomainSet(bp, a)
	case *ip_set.Args:
		return ip_set.NewIPSet(bp, a)
	case *hosts.Args:
		return hosts.NewHosts(a)
	case *arbitrary.Args:
		return arbitrary.NewArbitrary(a)
	case *redirect.Args:
		return redirect.NewRedirect(a)
	case *ecs_handler.Args:
		return ecs_handler.NewHandler(*a)
	case *sleep.Args:
		return sleep.Init(bp, a)
	case *fallback.Args:
		return fallback.Init(bp, a)
	case *sequence.Args:
		return sequence.NewSequenceWithSetup(bp, *a, offlineSetup)
	case *fastforward.Args:
		return fastforward.CheckForward(a)
	case *rate_limiter.Args:
		return sequence.MatchAlwaysTrue{}, nil
	case *cache.Args, *reverselookup.Args:
		return sequence.ActionAccept{}, nil
	case *udp_server.Args:
		return checkServer(bp, a.Entry, a.Listen, "", "", false)
	case *tcp_server.Args:
		return checkServer(bp, a.Entry, a.Listen, a.Cert, a.Key, false)
	case *quic_server.Args:
		return checkServer(bp, a.Entry, a.Listen, a.Cert, a.Key, true)
	case *http_server.Args:
		paths := make(map[string]bool)
		for i, entry := range a.Entries {
			if _, err := server_utils.NewHandler(bp, entry.Exec); err != nil {
				return nil, fmt.Errorf("entry #%d: %w", i, err)
			}
			if entry.Path == "" || paths[entry.Path] {
				return nil, fmt.Errorf("entry #%d: empty or duplicate HTTP path %q", i, entry.Path)
			}
			paths[entry.Path] = true
		}
		return struct{}{}, checkListener(a.Listen, a.Cert, a.Key)
	default:
		return nil, fmt.Errorf("no offline checker for %T", args)
	}
}

func checkServer(bp *coremain.BP, entry, listen, cert, key string, requireTLS bool) (any, error) {
	if _, err := server_utils.NewHandler(bp, entry); err != nil {
		return nil, err
	}
	if requireTLS && (cert == "" || key == "") {
		return nil, fmt.Errorf("QUIC server requires a TLS certificate and key")
	}
	return struct{}{}, checkListener(listen, cert, key)
}

func checkListener(listen, cert, key string) error {
	if listen != "" && !strings.HasPrefix(listen, "@") {
		_, port, err := net.SplitHostPort(listen)
		if err != nil {
			return fmt.Errorf("invalid listen address: %w", err)
		}
		if port != "" && strings.Trim(port, "0123456789") == "" {
			if _, err := strconv.ParseUint(port, 10, 16); err != nil {
				return fmt.Errorf("invalid listen port: %w", err)
			}
		}
	}
	if cert != "" || key != "" {
		if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
			return fmt.Errorf("failed to read TLS certificate: %w", err)
		}
	}
	return nil
}

// Use an explicit allowlist to avoid accidentally running new actions with I/O.
func offlineSetup(typ string) sequence.ExecQuickSetupFunc {
	setup := sequence.GetExecQuickSetup(typ)
	if setup == nil {
		return nil
	}
	switch typ {
	case "goto", "jump", "reject", "black_hole", "ttl", "sleep", "ecs",
		"mark", "query_trace", "metrics_collector", "forward_edns0opt":
		return setup
	}
	return func(_ sequence.BQ, s string) (any, error) {
		var err error
		switch typ {
		case fastforward.PluginType:
			return fastforward.CheckForward(fastforward.ParseArgs(s))
		case cache.PluginType:
			if s != "" {
				_, err = strconv.Atoi(s)
			}
		case ipset.PluginType:
			_, err = ipset.ParseArgs(s)
		case nftset.PluginType:
			_, err = nftset.ParseArgs(s)
		}
		return sequence.ActionAccept{}, err
	}
}

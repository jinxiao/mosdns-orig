/*
 * Copyright (C) 2020-2022, IrineSistiana
 *
 * This file is part of mosdns.
 *
 * mosdns is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * mosdns is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package sequence

import (
	"context"
	"strings"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/pkg/status"
)

const PluginType = "sequence"

func init() {
	coremain.RegNewPluginFunc(PluginType, Init, func() any { return new(Args) })

	MustRegExecQuickSetup("accept", setupAccept)
	MustRegExecQuickSetup("reject", setupReject)
	MustRegExecQuickSetup("return", setupReturn)
	MustRegExecQuickSetup("goto", setupGoto)
	MustRegExecQuickSetup("jump", setupJump)
	MustRegExecQuickSetup("query_trace", setupQueryTrace)
	MustRegMatchQuickSetup("_true", setupTrue) // add _ prefix to avoid being mis-parsed as bool
	MustRegMatchQuickSetup("_false", setupFalse)
}

type Sequence struct {
	chain            []*ChainNode
	anonymousPlugins []any
}

func (s *Sequence) Close() error {
	for _, plugin := range s.anonymousPlugins {
		closePlugin(plugin)
	}
	return nil
}

type Args = []RuleArgs

func Init(bp *coremain.BP, args any) (any, error) {
	return NewSequence(bp, *args.(*Args))
}

func registerRules(svc *status.Service, tag string, rules []RuleConfig) {
	var p status.Plugin
	for _, cfg := range rules {
		r := status.Rule{Action: cfg.Type, Target: cfg.Tag}
		if cfg.Type == "jump" || cfg.Type == "goto" {
			r.Target = cfg.Args
		}
		if cfg.Type == "forward" {
			addresses := strings.Fields(cfg.Args)
			r.Upstreams = make([]string, len(addresses))
			if svc.DetailsEnabled() {
				for _, addr := range addresses {
					r.Endpoints = append(r.Endpoints, status.NewEndpoint("", addr))
				}
			}
		} else if cfg.Tag != "" && svc.PluginType(cfg.Tag) == "forward" {
			r.Upstreams = strings.Fields(cfg.Args)
			r.Endpoints = svc.SelectedEndpoints(cfg.Tag, r.Upstreams)
		}
		for _, m := range cfg.Matches {
			r.Matches = append(r.Matches, m.label(false))
			if !svc.DetailsEnabled() {
				continue
			}
			r.Conditions = append(r.Conditions, m.label(true))
			if m.Type != "qname" && m.Type != "cname" {
				continue
			}
			for _, arg := range strings.Fields(m.Args) {
				if tag, ok := strings.CutPrefix(arg, "$"); ok {
					if set := svc.DomainSet(tag); set != nil {
						r.DomainSets = append(r.DomainSets, set)
					}
				}
			}
		}
		p.Rules = append(p.Rules, r)
	}
	svc.Register(tag, p)
}

type customSetup struct {
	BQ
	lookup func(string) ExecQuickSetupFunc
}

// NewSequenceWithSetup resolves inline actions through lookup. This allows
// offline checks to use the same rules and references without starting I/O.
func NewSequenceWithSetup(bq BQ, ra []RuleArgs, lookup func(string) ExecQuickSetupFunc) (*Sequence, error) {
	return NewSequence(customSetup{BQ: bq, lookup: lookup}, ra)
}

func NewSequence(bq BQ, ra []RuleArgs) (*Sequence, error) {
	s := &Sequence{}

	var rc []RuleConfig
	for _, ra := range ra {
		rc = append(rc, parseArgs(ra))
	}
	if err := s.buildChain(bq, rc); err != nil {
		_ = s.Close()
		return nil, err
	}
	if bp, ok := bq.(*coremain.BP); ok && bp.M().Status() != nil {
		registerRules(bp.M().Status(), bp.Tag(), rc)
	}
	return s, nil
}

func (s *Sequence) Exec(ctx context.Context, qCtx *query_context.Context) error {
	walker := NewChainWalker(s.chain, nil)
	return walker.ExecNext(ctx, qCtx)
}

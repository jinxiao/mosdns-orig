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

package domain_set

import (
	"bytes"
	"fmt"
	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/pkg/matcher/domain"
	"github.com/IrineSistiana/mosdns/v5/plugin/data_provider"
	"github.com/IrineSistiana/mosdns/v5/plugin/data_provider/geodata"
	"github.com/IrineSistiana/mosdns/v5/plugin/data_provider/internal/reload"
	"os"
)

const PluginType = "domain_set"

func init() {
	coremain.RegNewPluginFunc(PluginType, Init, func() any { return new(Args) })
}

func Init(bp *coremain.BP, args any) (any, error) {
	a := args.(*Args)
	set, err := NewDomainSet(bp, a)
	if err != nil {
		return nil, err
	}
	if svc := bp.M().Status(); svc != nil && svc.DetailsEnabled() {
		var tags []string
		for _, source := range a.GeoSite {
			tags = append(tags, source.Tags...)
		}
		svc.RegisterDomainSet(bp.Tag(), len(a.Exps), tags)
	}
	set.rules.Start(bp)
	return set, nil
}

type Args struct {
	GeoSite        []geodata.Source `yaml:"geosite"`
	Exps           []string         `yaml:"exps"`
	Sets           []string         `yaml:"sets"`
	Files          []string         `yaml:"files"`
	AutoReload     bool             `yaml:"auto_reload"`
	ManualReload   bool             `yaml:"manual_reload"`
	ReloadInterval int              `yaml:"reload_interval"`
}

var _ data_provider.DomainMatcherProvider = (*DomainSet)(nil)

type DomainSet struct {
	rules *reload.Set[geodata.Sites]
	sets  MatcherGroup
}

func (s *DomainSet) Close() error { return s.rules.Close() }

// Return the provider itself so previously resolved references follow reloads.
func (s *DomainSet) GetDomainMatcher() domain.Matcher[struct{}] { return s }

func (s *DomainSet) Match(name string) (struct{}, bool) {
	if _, ok := s.rules.Current().Match(name); ok {
		return struct{}{}, true
	}
	return s.sets.Match(name)
}

func NewDomainSet(bp *coremain.BP, args *Args) (*DomainSet, error) {
	return newSet(bp, args, false)
}

// Check validates all rules for offline configuration checks without building Geo indexes.
func Check(bp *coremain.BP, args *Args) (*DomainSet, error) {
	return newSet(bp, args, true)
}

func newSet(bp *coremain.BP, args *Args, checkOnly bool) (*DomainSet, error) {
	files := geodata.Files(args.Files, args.GeoSite)
	rules, err := reload.New(files, args.AutoReload, args.ManualReload, args.ReloadInterval, func() (*geodata.Sites, error) {
		m := domain.NewDomainMixMatcher()
		if err := LoadExpsAndFiles(args.Exps, args.Files, m); err != nil {
			return nil, err
		}
		return geodata.LoadSites(args.GeoSite, m, checkOnly)
	})
	if err != nil {
		return nil, err
	}
	set := &DomainSet{rules: rules}
	for _, tag := range args.Sets {
		provider, _ := bp.M().GetPlugin(tag).(data_provider.DomainMatcherProvider)
		if provider == nil {
			return nil, fmt.Errorf("%s is not a DomainMatcherProvider", tag)
		}
		set.sets = append(set.sets, provider.GetDomainMatcher())
	}
	return set, nil
}

func LoadExpsAndFiles(exps []string, fs []string, m *domain.MixMatcher[struct{}]) error {
	if err := LoadExps(exps, m); err != nil {
		return err
	}
	if err := LoadFiles(fs, m); err != nil {
		return err
	}
	return nil
}

func LoadExps(exps []string, m *domain.MixMatcher[struct{}]) error {
	for i, exp := range exps {
		if err := m.Add(exp, struct{}{}); err != nil {
			return fmt.Errorf("failed to load expression #%d %s, %w", i, exp, err)
		}
	}
	return nil
}

func LoadFiles(fs []string, m *domain.MixMatcher[struct{}]) error {
	for i, f := range fs {
		if err := LoadFile(f, m); err != nil {
			return fmt.Errorf("failed to load file #%d %s, %w", i, f, err)
		}
	}
	return nil
}

func LoadFile(f string, m *domain.MixMatcher[struct{}]) error {
	if len(f) > 0 {
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}

		if err := domain.LoadFromTextReader[struct{}](m, bytes.NewReader(b), nil); err != nil {
			return err
		}
	}
	return nil
}

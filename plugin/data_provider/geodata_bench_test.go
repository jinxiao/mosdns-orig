package data_provider_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/IrineSistiana/mosdns/v5/plugin/data_provider/domain_set"
	"github.com/IrineSistiana/mosdns/v5/plugin/data_provider/geodata"
	"github.com/IrineSistiana/mosdns/v5/plugin/data_provider/ip_set"
)

func BenchmarkGeodata(b *testing.B) {
	dir := os.Getenv("MOSDNS_GEODATA_DIR")
	if dir == "" {
		b.Skip("set MOSDNS_GEODATA_DIR to a directory containing geosite.dat and geoip.dat")
	}
	sites := &domain_set.Args{GeoSite: []geodata.Source{{File: filepath.Join(dir, "geosite.dat"), Tags: []string{"cn", "google@cn"}}}}
	ips := &ip_set.Args{GeoIP: []geodata.Source{{File: filepath.Join(dir, "geoip.dat"), Tags: []string{"cn", "private"}}}}
	for _, kind := range []string{"GeoSite", "GeoIP", "Both"} {
		b.Run(kind, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if kind != "GeoIP" {
					set, err := domain_set.NewDomainSet(nil, sites)
					if err != nil {
						b.Fatal(err)
					}
					set.Close()
				}
				if kind != "GeoSite" {
					set, err := ip_set.NewIPSet(nil, ips)
					if err != nil {
						b.Fatal(err)
					}
					set.Close()
				}
			}
		})
	}
}

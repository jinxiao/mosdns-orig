package coremain

import (
	"testing"

	dto "github.com/prometheus/client_model/go"
)

func TestBuildInfoMetric(t *testing.T) {
	prev := buildVersion
	t.Cleanup(func() { buildVersion = prev })

	SetBuildVersion("v2027.1.2-rc.2")
	reg := newMetricsReg()
	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather metrics: %v", err)
	}
	var found *dto.MetricFamily
	for _, mf := range families {
		if mf.GetName() == "mosdns_build_info" {
			found = mf
			break
		}
	}
	if found == nil {
		t.Fatalf("mosdns_build_info metric missing")
	}
	if found.GetType() != dto.MetricType_GAUGE || len(found.GetMetric()) != 1 {
		t.Fatalf("unexpected metric shape: %v", found)
	}
	m := found.GetMetric()[0]
	if m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected gauge value 1, got %v", m.GetGauge().GetValue())
	}
	var versionLabel string
	for _, lp := range m.GetLabel() {
		if lp.GetName() == "version" {
			versionLabel = lp.GetValue()
		}
	}
	if versionLabel != "v2027.1.2-rc.2" {
		t.Fatalf("expected version label v2027.1.2-rc.2, got %q", versionLabel)
	}
}

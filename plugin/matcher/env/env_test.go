package env

import "testing"

func TestQuickSetupEnv(t *testing.T) {
	t.Setenv("MOSDNS_TEST_MODE", "mode=active")
	t.Setenv("MOSDNS_TEST_OTHER", "present")
	for _, tt := range []struct {
		args string
		want bool
	}{
		{"MOSDNS_TEST_MODE", true},
		{"MOSDNS_TEST_MODE mode=active", true},
		{"MOSDNS_TEST_MODE MOSDNS_TEST_OTHER", false},
	} {
		m, err := QuickSetup(nil, tt.args)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := m.Match(t.Context(), nil); err != nil || got != tt.want {
			t.Errorf("%q: got (%v, %v), want (%v, nil)", tt.args, got, err, tt.want)
		}
	}
}

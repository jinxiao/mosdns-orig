package coremain

import "testing"

func TestStatusEnabled(t *testing.T) {
	yes, no := true, false
	for _, tc := range []struct {
		addr string
		flag *bool
		want bool
	}{
		{"", nil, false}, {"", &yes, false}, {"0.0.0.0:8080", nil, false}, {":8080", nil, false},
		{"127.0.0.1:8080", nil, true}, {"localhost:8080", nil, true}, {"[::1]:8080", nil, true},
		{"127.0.0.1:8080", &no, false}, {"0.0.0.0:8080", &yes, true},
	} {
		a := APIConfig{HTTP: tc.addr, Status: tc.flag}
		if a.statusEnabled() != tc.want {
			t.Errorf("HTTP %q, status %v: want %v", tc.addr, tc.flag, tc.want)
		}
	}
}

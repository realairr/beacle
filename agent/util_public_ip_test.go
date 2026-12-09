package main

import "testing"

func TestAgentGeoEgressOK(t *testing.T) {
	tests := []struct {
		ip   string
		want bool
	}{
		{"", false},
		{"100.93.90.47", false},
		{"192.168.1.1", false},
		{"203.0.113.5", true},
		{"2607:f8b0:4004:c08::65", true},
		{"fd7a:115c:a1e0::1", false},
	}
	for _, tt := range tests {
		if got := agentGeoEgressOK(tt.ip); got != tt.want {
			t.Errorf("%q: got %v want %v", tt.ip, got, tt.want)
		}
	}
}

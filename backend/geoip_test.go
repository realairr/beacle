package main

import (
	"net"
	"testing"

	"beacle/shared"
)

func TestIsTailscaleIP(t *testing.T) {
	tests := []struct {
		ip   string
		want bool
	}{
		{"100.93.90.47", true},
		{"203.0.113.5", false},
		{"fd7a:115c:a1e0::1", true},
		{"2607:f8b0:4004:c08::65", false},
	}
	for _, tt := range tests {
		if got := isTailscaleIP(net.ParseIP(tt.ip)); got != tt.want {
			t.Errorf("%s: got %v want %v", tt.ip, got, tt.want)
		}
	}
}

func TestApplyPublicIPGeoRespectsManualPin(t *testing.T) {
	e := &VPSEntry{VPS: shared.VPS{
		Latitude: 35.2, Longitude: -80.8, LocationManual: true, PublicIP: "",
	}}
	applyPublicIPGeo(e, "2607:f8b0:4004:c08::65")
	if e.VPS.Latitude != 35.2 || e.VPS.Longitude != -80.8 {
		t.Fatalf("manual pin moved: got %.4f,%.4f", e.VPS.Latitude, e.VPS.Longitude)
	}
	if e.VPS.PublicIP != "2607:f8b0:4004:c08::65" {
		t.Fatalf("public ip not stored: %q", e.VPS.PublicIP)
	}
}
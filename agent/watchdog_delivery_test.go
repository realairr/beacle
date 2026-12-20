package main

import (
	"beacle/shared"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBackupTakesOverAndReportsPrimaryRecovery(t *testing.T) {
	f := withFakeFleet(t, true, map[string]bool{"witness": true})
	w, wc := fleetFixture("peer", "primary", "witness")
	wc.Role, wc.PrimaryID = "secondary", "primary"
	w.cfg = wc
	for range watchdogDownAfter - 1 {
		w.probePeers(wc, true)
	}
	if len(f.notices()) != 0 {
		t.Fatal("premature failover")
	}
	w.probePeers(wc, true)
	w.probePeers(wc, true)
	if len(f.notices()) != 2 {
		t.Fatal(f.notices())
	}
	// A new election on reconnect must not erase the two recoveries.
	wc.Role, wc.PrimaryID = "primary", wc.SelfID
	if err := w.setConfig(&Config{path: filepath.Join(t.TempDir(), "config.json")}, wc); err != nil {
		t.Fatal(err)
	}
	f.set(true, map[string]bool{"witness": true, "primary": true, "peer": true})
	w.probePeers(wc, false)
	w.probePeers(wc, false)
	if len(f.notices()) != 4 || !strings.Contains(f.notices()[3], "primary reachable again") {
		t.Fatal(f.notices())
	}
}

func TestWatchdogFileAndRevision(t *testing.T) {
	w, wc := fleetFixture("peer")
	cfg := &Config{path: filepath.Join(t.TempDir(), "config.json")}
	wc.Revision = "current"
	if err := w.setConfig(cfg, wc); err != nil {
		t.Fatal(err)
	}
	if loadWatchdogConfig(cfg).Revision != "current" {
		t.Fatal("failed to reload watchdog")
	}
	f := withFakeFleet(t, true, nil)
	if _, err := w.deliver(shared.WebhookMessage{Revision: "obsolete"}); err == nil || len(f.notices()) != 0 {
		t.Fatal("stale send")
	}
	bad := &Config{path: filepath.Join(cfg.StateDir(), "missing", "config.json")}
	if w.setConfig(bad, shared.WatchdogConfig{}) == nil || w.snapshot().Revision != "current" {
		t.Fatal("bad write replaced active state")
	}
	if err := os.WriteFile(watchdogPath(cfg), []byte(`{"enabled":true,"peers":"bad"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if loadWatchdogConfig(cfg).Enabled {
		t.Fatal("partial configuration loaded")
	}
}

func TestWatchdogDraftAndPartialFailure(t *testing.T) {
	old := sendWebhook
	defer func() { sendWebhook = old }()
	sendWebhook = func(target shared.WebhookTarget, msg shared.WebhookMessage) error {
		if target.URL == "https://example.invalid/error" {
			return shared.WebhookHTTPError(403)
		}
		return nil
	}
	api := &APIServer{cfg: &Config{Token: "test"}}
	code, b := api.Dispatch("POST", "/api/watchdog/test", []byte(`{"targets":[{"kind":"ntfy","url":"https://example.invalid/error"},{"kind":"ntfy","url":"https://example.invalid/ok"}]}`))
	var res shared.WatchdogSendResult
	if code != 200 || json.Unmarshal(b, &res) != nil || !res.Sent || res.Failed != 1 || res.HTTPStatus != 403 {
		t.Fatalf("%d %s", code, b)
	}
}

func TestWireGuardOnlyDoesNotTrustPublicAgentPort(t *testing.T) {
	for _, host := range []string{"", "0.0.0.0", "127.0.0.1", "203.0.113.1", "100.128.0.1"} {
		if privateProbeIP(host) {
			t.Fatalf("invalid private probe host %s", host)
		}
	}
	if !privateProbeIP("100.64.0.7") {
		t.Fatal("missing private route")
	}
	if agentAlive(shared.WatchdogPeer{ID: "vps", Host: "127.0.0.1", WireGuard: true}) {
		t.Fatal("trusted public address")
	}
}

package main

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"beacle/shared"
)

func testWatchers(t *testing.T, agents ...*wsAgent) *Server {
	t.Helper()
	s := newWGTestServer(t)
	ts := httptest.NewServer(s.AgentRoutes())
	t.Cleanup(ts.Close)
	for _, a := range agents {
		s.store.CreateVPS(a.name, a.name, "")
		a.dial(t, ts.URL)
		t.Cleanup(a.cut)
	}
	waitFor(t, "all connected", func() bool { return s.agentHub.ConnectedCount() == len(agents) })
	return s
}

func TestDeliveryWaitsForCurrentConfig(t *testing.T) {
	start, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	var stale, confirmed atomic.Bool
	agent := &wsAgent{name: "a", reply: func(cmd *shared.AgentCommand) (int, json.RawMessage) {
		if cmd.Path == "/api/watchdog/send" {
			if !confirmed.Load() {
				stale.Store(true)
			}
			return 200, json.RawMessage(`{"sent":true}`)
		}
		var config shared.WatchdogConfig
		_ = json.Unmarshal(cmd.Body, &config)
		if config.Enabled {
			if strings.HasSuffix(config.Webhooks[0].URL, "/old") {
				once.Do(func() { close(start); <-release })
			} else {
				confirmed.Store(true)
			}
		}
		return 200, json.RawMessage(`{"ok":true}`)
	}}
	w := testWatchers(t, agent).webhooks
	set := func(name string) {
		if err := w.SetTargets([]shared.WebhookTarget{{Kind: "ntfy", URL: "https://ntfy.invalid/" + name}}); err != nil {
			t.Fatal(err)
		}
	}
	set("old")
	select {
	case <-start:
	case <-time.After(3 * time.Second):
		t.Fatal("no push")
	}
	set("new")
	done := make(chan error, 1)
	go func() { _, err := w.SendTest(); done <- err }()
	select {
	case <-done:
		close(release)
		t.Fatal("send completed before config")
	case <-time.After(30 * time.Millisecond):
	}
	close(release)
	if err := <-done; err != nil || stale.Load() || !confirmed.Load() {
		t.Fatal("stale config", err)
	}
}

func TestDeliverySkipsUnconfirmedWatcher(t *testing.T) {
	a := &wsAgent{name: "a", reply: func(cmd *shared.AgentCommand) (int, json.RawMessage) {
		return 500, json.RawMessage(`{"error":"private URL"}`)
	}}
	b := &wsAgent{name: "b"}
	s := testWatchers(t, a, b)
	var id string
	for _, v := range s.store.ListVPS() {
		if v.Name == "a" {
			id = v.ID
		}
	}
	if err := s.webhooks.SetPins(id, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.webhooks.SetTargets([]shared.WebhookTarget{{Kind: "ntfy", URL: "https://ntfy.invalid/topic"}}); err != nil {
		t.Fatal(err)
	}
	via, err := s.webhooks.SendTest()
	if err != nil || !strings.Contains(via, "secondary") {
		t.Fatal(via, err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.sends) != 0 {
		t.Fatal("used unconfirmed primary")
	}
}

func TestDraftTestReportsPartialWithoutSaving(t *testing.T) {
	a := &wsAgent{name: "a", reply: func(cmd *shared.AgentCommand) (int, json.RawMessage) {
		if cmd.Path == "/api/watchdog/test" && strings.Contains(string(cmd.Body), "draft") {
			return 200, json.RawMessage(`{"sent":true,"failed":1,"http_status":403,"reason":"secret"}`)
		}
		return 200, json.RawMessage(`{"ok":true}`)
	}}
	s := testWatchers(t, a)
	r := httptest.NewRequest("POST", "/api/webhooks/test-draft", strings.NewReader(`{"targets":[{"kind":"ntfy","url":"https://ntfy.invalid/draft"}]}`))
	rec := httptest.NewRecorder()
	s.handleTestDraft(rec, r)
	if rec.Code != 502 || !strings.Contains(rec.Body.String(), "403") || strings.Contains(rec.Body.String(), "secret") || len(s.webhooks.Targets()) != 0 {
		t.Fatal(rec.Body)
	}
}

func TestWebhookRecoveryOnlyOnResolution(t *testing.T) {
	s := newWGTestServer(t)
	e := s.alerts
	var got []shared.WebhookMessage
	e.SetNotifier(func(m shared.WebhookMessage) { got = append(got, m) })
	v := shared.VPS{ID: "a", Name: "demo"}
	e.fire(v, shared.AlertAgentOffline, shared.SeverityCritical, "", "offline")
	e.resolve(v.ID, shared.AlertAgentOffline, "", false)
	e.fire(v, shared.AlertAgentDown, shared.SeverityCritical, "", "down")
	e.clearReachability(v.ID)
	e.clearReachability(v.ID)
	e.fire(v, shared.AlertCPUHigh, shared.SeverityWarning, "", "high")
	e.clear(v.ID, shared.AlertCPUHigh, "")
	e.clear(v.ID, shared.AlertCPUHigh, "")
	if len(got) != 5 || !got[2].Recovery || !got[4].Recovery || got[0].Incident != got[2].Incident || got[2].Alert != "" {
		t.Fatal(got)
	}
}

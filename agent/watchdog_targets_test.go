package main

import (
	"path/filepath"
	"testing"

	"beacle/shared"
)

func TestOneBadWebhookDoesNotStopTheOthers(t *testing.T) {
	w := &watchdog{}
	err := w.setConfig(&Config{path: filepath.Join(t.TempDir(), "config.json")}, shared.WatchdogConfig{Webhooks: []shared.WebhookTarget{
		{Kind: shared.WebhookDiscord, URL: "http://discord.example/api/webhooks/1/x"},
		{Kind: shared.WebhookNtfy, URL: "https://ntfy.sh/topic"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if got := w.snapshot().Webhooks; len(got) != 1 || got[0].Kind != shared.WebhookNtfy {
		t.Fatalf("%+v", got)
	}
}

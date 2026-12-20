package shared

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"testing"
	"unicode/utf16"
)

type testWebhookTransport func(*http.Request) (*http.Response, error)

func (f testWebhookTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func stubWebhook(t *testing.T, fn testWebhookTransport) {
	old := webhookHTTP.Transport
	webhookHTTP.Transport = fn
	t.Cleanup(func() { webhookHTTP.Transport = old })
}

func TestWebhookProviders(t *testing.T) {
	msg := WebhookMessage{Title: "Łódź — <test> & 🚨", Body: strings.Repeat("😀", 3000), Severity: "critical"}
	stubWebhook(t, func(r *http.Request) (*http.Response, error) {
		switch r.URL.Host {
		case "api.telegram.org":
			var b map[string]string
			if json.NewDecoder(r.Body).Decode(&b) != nil || b["parse_mode"] != "" || b["chat_id"] != "42" ||
				!strings.HasPrefix(b["text"], msg.Title+"\n") || len(utf16.Encode([]rune(b["text"]))) > 4096 || r.URL.Path != "/botdemo/sendMessage" {
				t.Error("wrong Telegram payload")
			}
		case "ntfy.invalid":
			title, err := new(mime.WordDecoder).DecodeHeader(r.Header.Get("Title"))
			if err != nil || title != msg.Title || r.Header.Get("Authorization") != "Bearer demo" || r.Header.Get("Priority") != "urgent" {
				t.Error("wrong ntfy headers")
			}
		case "discord.invalid":
			var b struct {
				Embeds []struct{ Title, Description string }
			}
			if json.NewDecoder(r.Body).Decode(&b) != nil || len(b.Embeds) != 1 {
				t.Fatal("missing embed")
			}
			for s, n := range map[string]int{b.Embeds[0].Title: 256, b.Embeds[0].Description: 4096} {
				if len(utf16.Encode([]rune(s))) > n || !strings.HasSuffix(s, "…") || strings.Contains(s, "�") {
					t.Error("bad Unicode truncation")
				}
			}
		default:
			t.Fatal("unexpected recipient")
		}
		return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
	})
	for _, target := range []WebhookTarget{
		{Kind: " Telegram ", URL: " demo ", ChatID: " 42 "},
		{Kind: "ntfy", URL: " https://ntfy.invalid/topic ", NtfyToken: " demo "},
		{Kind: "discord", URL: "https://discord.invalid/hook"},
	} {
		if target.Kind == "discord" {
			msg.Title = strings.Repeat(msg.Title, 200)
		}
		if err := SendWebhook(target, msg); err != nil {
			t.Fatal(err)
		}
	}
}

func TestWebhookNeverEchoesSecretsOrFollowsRedirects(t *testing.T) {
	target := WebhookTarget{Kind: "telegram", URL: "sensitive", ChatID: "1"}
	for _, status := range []int{0, 307, 401, 429} {
		calls := 0
		stubWebhook(t, func(r *http.Request) (*http.Response, error) {
			calls++
			if status == 0 {
				return nil, errors.New("sensitive")
			}
			return &http.Response{StatusCode: status, Header: http.Header{"Location": {"https://elsewhere.invalid/sensitive"}}, Body: io.NopCloser(strings.NewReader("sensitive"))}, nil
		})
		err := SendWebhook(target, WebhookMessage{Title: "test"})
		if err == nil || strings.Contains(err.Error(), "sensitive") || calls != 1 {
			t.Fatal("unsafe or missing error")
		}
	}
}

func TestNtfyValidation(t *testing.T) {
	for _, url := range []string{"https://ntfy.sh", "https://ntfy.sh/", "https:///topic", "https://ntfy.sh/a/b", "https://ntfy.sh/bad%20topic", "http://ntfy.invalid/topic"} {
		if ValidateWebhookTarget(WebhookTarget{Kind: "ntfy", URL: url, NtfyToken: "demo"}) == nil {
			t.Errorf("accepted %s", url)
		}
	}
}

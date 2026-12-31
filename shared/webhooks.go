package shared

// The backend prepares notifications and the fleet watchers send them.
// A watcher can also raise an alert while the panel is closed.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	WebhookDiscord  = "discord"
	WebhookNtfy     = "ntfy"
	WebhookTelegram = "telegram"
)

// WebhookTarget is one notification destination. URL holds the Discord
// webhook URL, the ntfy topic URL, or the Telegram bot token (with ChatID).
type WebhookTarget struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"` // discord | ntfy | telegram
	URL       string `json:"url"`
	ChatID    string `json:"chat_id,omitempty"` // telegram only
	NtfyToken string `json:"ntfy_token,omitempty"`
}

// WebhookMessage is one notification. VPSID and Alert name what it is about
// when it is an alert, so a watcher can check the claim from where it stands
// before passing it on (see agent/watchdog.go). Both are blank for anything
// else — tests, recoveries — which is sent as is.
type WebhookMessage struct {
	// Incident and Recovery stay in the panel's ordered delivery queue.
	Incident string `json:"-"`
	Recovery bool   `json:"-"`
	Revision string `json:"revision,omitempty"`
	Title    string `json:"title"`
	Body     string `json:"body"`
	Severity string `json:"severity"` // info | warning | critical
	VPSID    string `json:"vps_id,omitempty"`
	VPSName  string `json:"vps_name,omitempty"`
	Alert    string `json:"alert,omitempty"` // AlertType
}

// WatchdogSendResult is a watcher's answer to a send request. Sent=false with
// a Reason means the watcher checked the alert and found it untrue from its
// side (the agent answers it), so nothing went out — on purpose.
type WatchdogSendResult struct {
	Failed     int    `json:"failed,omitempty"`
	HTTPStatus int    `json:"http_status,omitempty"`
	Sent       bool   `json:"sent"`
	Reason     string `json:"reason,omitempty"`
}

// WatchdogPeer is one fleet member a watcher keeps an eye on.
type WatchdogPeer struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Host      string `json:"host"` // host probe
	WireGuard bool   `json:"wireguard,omitempty"`
	TailnetIP string `json:"tailnet_ip,omitempty"`
	// AgentPort is where the peer's agent answers liveness probes from other
	// agents (see agent/liveness.go). Zero means DefaultAgentPort.
	AgentPort int `json:"agent_port,omitempty"`
}

// Reachability alert texts, shared so the panel and a watcher that rewrites
// the alert after checking it word it the same (the app translates them by
// matching this exact English).
const (
	MsgAgentDown    = "Agent is not responding — the VPS itself still answers"
	MsgAgentOffline = "VPS offline — no answer on its address"
)

// AgentLivenessPath is the one unauthenticated route an agent serves to the
// tailnet: proof that the process is up, so a watcher can tell a dead agent
// from a panel that merely lost its tunnel.
const AgentLivenessPath = "/beacle/alive"

// AgentLiveness is the body of AgentLivenessPath.
type AgentLiveness struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	// Backend reports whether this agent's own tunnel to the panel is up.
	Backend bool `json:"backend"`
}

// WatchdogConfig is pushed by the backend to the elected watchers. Disabled
// agents keep the file but never act on it.
type WatchdogConfig struct {
	Revision  string          `json:"revision,omitempty"`
	Enabled   bool            `json:"enabled"`
	Role      string          `json:"role"` // primary | secondary | ""
	SelfID    string          `json:"self_id"`
	PrimaryID string          `json:"primary_id"`
	Webhooks  []WebhookTarget `json:"webhooks"`
	Peers     []WatchdogPeer  `json:"peers"`
	// PanelQuietMin, when set, is how long the panel may be unreachable
	// before the watcher says so. Zero: never (the default — the panel is
	// a desktop app, and a closed lid is no news).
	PanelQuietMin int `json:"panel_quiet_min,omitempty"`
}

// WatchdogStatus is the panel-facing summary (counts, never secret URLs).
type WatchdogStatus struct {
	Enabled  bool   `json:"enabled"`
	Role     string `json:"role"`
	Peers    int    `json:"peers"`
	Webhooks int    `json:"webhooks"`
}

// Never forward webhook credentials or the notification on redirects.
var webhookHTTP = &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}}

var topicName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func NormalizeWebhookTarget(t WebhookTarget) WebhookTarget {
	t.Kind = strings.ToLower(strings.TrimSpace(t.Kind))
	t.URL = strings.TrimSpace(t.URL)
	t.ChatID = strings.TrimSpace(t.ChatID)
	t.NtfyToken = strings.TrimSpace(t.NtfyToken)
	if t.Kind != WebhookTelegram {
		t.ChatID = ""
	}
	if t.Kind != WebhookNtfy {
		t.NtfyToken = ""
	}
	return t
}

func ValidateWebhookTarget(t WebhookTarget) error {
	t = NormalizeWebhookTarget(t)
	switch t.Kind {
	case WebhookDiscord, WebhookNtfy:
		u, err := url.Parse(t.URL)
		if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") || u.Fragment != "" {
			return fmt.Errorf("%s needs a valid http(s) URL", t.Kind)
		}
		if t.Kind == WebhookNtfy {
			topic := u.Path[strings.LastIndex(u.Path, "/")+1:]
			if !topicName.MatchString(topic) || (strings.EqualFold(u.Hostname(), "ntfy.sh") && u.Path != "/"+topic) {
				return errors.New("ntfy needs a topic URL ending with a topic name")
			}
			if strings.ContainsAny(t.NtfyToken, " \t\r\n") || (u.User != nil && t.NtfyToken != "") {
				return errors.New("invalid or conflicting ntfy credentials")
			}
		}
		// A Discord webhook URL is itself the secret (token in the path), so
		// it never goes over plain HTTP (audit shared M1).
		if t.Kind == WebhookDiscord && u.Scheme != "https" {
			return errors.New("discord webhook needs HTTPS")
		}
		if (t.NtfyToken != "" || u.User != nil) && u.Scheme != "https" {
			return errors.New("credentials require HTTPS")
		}
	case WebhookTelegram:
		if t.URL == "" || strings.ContainsAny(t.URL, "/?#% \t\r\n") || t.ChatID == "" {
			return errors.New("telegram needs a bot token and a chat id")
		}
	default:
		return errors.New("unknown webhook kind")
	}
	return nil
}

func SendWebhook(t WebhookTarget, msg WebhookMessage) error {
	t = NormalizeWebhookTarget(t)
	if err := ValidateWebhookTarget(t); err != nil {
		return err
	}
	switch t.Kind {
	case WebhookDiscord:
		return sendDiscord(t.URL, msg)
	case WebhookNtfy:
		return sendNtfy(t, msg)
	default:
		return sendTelegram(t.URL, t.ChatID, msg)
	}
}

// Stay within provider limits even when a client counts emoji as two units.
func clipWebhook(s string, limit int) string {
	used, end := 0, 0
	for i, r := range s {
		if used < limit {
			end = i
		}
		used += utf16.RuneLen(r)
		if used > limit {
			return s[:end] + "…"
		}
	}
	return s
}

func discordColor(sev string) int {
	switch sev {
	case "critical":
		return 0xF87171
	case "warning":
		return 0xFBBF24
	default:
		return 0x4ADE80
	}
}

func sendDiscord(url string, msg WebhookMessage) error {
	payload := map[string]any{
		"username": "Beacle",
		"embeds": []map[string]any{
			{"title": clipWebhook(msg.Title, 256), "description": clipWebhook(msg.Body, 4096), "color": discordColor(msg.Severity)},
		},
	}
	return postJSON(url, payload)
}

func sendNtfy(t WebhookTarget, msg WebhookMessage) error {
	prio := "default"
	tags := "white_check_mark"
	switch msg.Severity {
	case "critical":
		prio = "urgent"
		tags = "rotating_light"
	case "warning":
		prio = "high"
		tags = "warning"
	}
	req, err := http.NewRequest("POST", t.URL, strings.NewReader(msg.Body))
	if err != nil {
		return errors.New("invalid ntfy URL")
	}
	if t.NtfyToken != "" {
		req.Header.Set("Authorization", "Bearer "+t.NtfyToken)
	}
	req.Header.Set("Title", mime.BEncoding.Encode("UTF-8", strings.Join(strings.Fields(msg.Title), " ")))
	req.Header.Set("Priority", prio)
	req.Header.Set("Tags", tags)
	return doWebhook(req)
}

func sendTelegram(token, chatID string, msg WebhookMessage) error {
	url := "https://api.telegram.org/bot" + token + "/sendMessage"
	payload := map[string]any{
		"chat_id": chatID,
		"text":    clipWebhook(msg.Title+"\n"+msg.Body, 4096),
	}
	return postJSON(url, payload)
}

func postJSON(url string, payload any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequest("POST", url, bytes.NewReader(data))
	if err != nil {
		return errors.New("invalid webhook URL")
	}
	req.Header.Set("Content-Type", "application/json")
	return doWebhook(req)
}

// Only the status code crosses the tunnel. Provider bodies and url.Error
// can both contain the full secret URL, even on failed DNS lookups.
type WebhookHTTPError int

func (e WebhookHTTPError) Error() string {
	return fmt.Sprintf("HTTP %d %s", int(e), http.StatusText(int(e)))
}

func doWebhook(req *http.Request) error {
	resp, err := webhookHTTP.Do(req)
	if err != nil {
		var dns *net.DNSError
		var n net.Error
		switch {
		case errors.As(err, &n) && n.Timeout():
			return errors.New("webhook timed out")
		case errors.As(err, &dns):
			return errors.New("webhook DNS lookup failed")
		default:
			return errors.New("webhook connection failed")
		}
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return WebhookHTTPError(resp.StatusCode)
	}
	return nil
}

type WatchdogTest struct {
	Targets []WebhookTarget `json:"targets"`
}

func WebhookTestMessage() WebhookMessage {
	return WebhookMessage{Title: "Beacle test notification", Body: "This destination received a test from Beacle.", Severity: "info"}
}

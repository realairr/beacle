package main

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"beacle/shared"
	"golang.org/x/crypto/ssh"
)

type mcpRig struct {
	t     *testing.T
	s     *Server
	h     http.Handler
	token string
	vps   string
	calls chan shared.AgentCommand // what reached the agent
}

// newMCPRig is a panel with one connected server, "web-1", whose agent
// answers every command with what respond returns.
func newMCPRig(t *testing.T, respond func(shared.AgentCommand) (int, string)) *mcpRig {
	t.Helper()
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	mcp, err := NewMCP(dir)
	if err != nil {
		t.Fatal(err)
	}
	hub := NewHub()
	s := &Server{store: store, hub: hub, agentHub: NewAgentHub(store, hub, nil, nil, nil),
		sshHosts: NewSSHHosts(dir), mcp: mcp, dataDir: dir}
	r := &mcpRig{t: t, s: s, h: requirePanelToken(strings.Repeat("p", 48), s.Routes()),
		vps: store.CreateVPS("web-1", "web-1", "100.64.0.1").VPS.ID, calls: make(chan shared.AgentCommand, 64)}
	_, r.token, err = mcp.addClient("claude")
	if err != nil {
		t.Fatal(err)
	}
	sess := fakeAgent(s.agentHub, r.vps)
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() {
		for {
			select {
			case <-stop:
				return
			case b := <-sess.send:
				var m shared.AgentWSMessage
				if json.Unmarshal(b, &m) != nil || m.Command == nil {
					continue
				}
				r.calls <- *m.Command
				code, body := respond(*m.Command)
				s.agentHub.handleMessage(sess, s, &shared.AgentWSMessage{Type: shared.AgentWSCommandResult,
					Result: &shared.AgentCommandResult{RequestID: m.Command.RequestID, StatusCode: code, Body: json.RawMessage(body)}})
			}
		}
	}()
	return r
}

func (r *mcpRig) rpc(token, method string, params any) (int, map[string]any) {
	r.t.Helper()
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	req := httptest.NewRequest("POST", "/mcp", strings.NewReader(string(b)))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	r.h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func (r *mcpRig) call(tool string, args map[string]any) (string, bool) {
	r.t.Helper()
	_, out := r.rpc(r.token, "tools/call", map[string]any{"name": tool, "arguments": args})
	res, ok := out["result"].(map[string]any)
	if !ok {
		r.t.Fatalf("%s: %v", tool, out)
	}
	text := res["content"].([]any)[0].(map[string]any)["text"].(string)
	return text, res["isError"].(bool)
}

func (r *mcpRig) allow(mode mcpMode, tools ...string) {
	r.t.Helper()
	if err := r.s.mcp.setAccess(r.vps, mcpAccess{Mode: mode, Tools: tools}); err != nil {
		r.t.Fatal(err)
	}
}

func (r *mcpRig) untouched(what string) {
	r.t.Helper()
	select {
	case c := <-r.calls:
		r.t.Fatalf("%s reached the server: %s %s", what, c.Method, c.Path)
	default:
	}
}

func okAgent(shared.AgentCommand) (int, string) { return 200, `{"ok":true}` }

func TestMCPNeedsItsOwnToken(t *testing.T) {
	r := newMCPRig(t, okAgent)
	for name, tok := range map[string]string{"none": "", "wrong": "bcmcp_x", "the panel's": strings.Repeat("p", 48)} {
		if code, _ := r.rpc(tok, "tools/list", nil); code != http.StatusUnauthorized {
			t.Errorf("%s token: %d", name, code)
		}
	}
	// And an MCP token opens nothing but MCP.
	req := httptest.NewRequest("GET", "/api/vps", nil)
	req.Header.Set("Authorization", "Bearer "+r.token)
	rec := httptest.NewRecorder()
	r.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("panel API with an MCP token: %d", rec.Code)
	}
	id := r.s.mcp.state.Clients[0].ID
	if ok, err := r.s.mcp.removeClient(id); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if code, _ := r.rpc(r.token, "ping", nil); code != http.StatusUnauthorized {
		t.Errorf("removed agent still gets in: %d", code)
	}
}

func TestMCPHandshake(t *testing.T) {
	r := newMCPRig(t, okAgent)
	_, out := r.rpc(r.token, "initialize", map[string]any{"protocolVersion": "2025-06-18"})
	if v := out["result"].(map[string]any)["protocolVersion"]; v != "2025-06-18" {
		t.Errorf("version = %v", v)
	}
	_, out = r.rpc(r.token, "initialize", map[string]any{"protocolVersion": "1999-01-01"})
	if v := out["result"].(map[string]any)["protocolVersion"]; v != mcpVersions[0] {
		t.Errorf("unknown version answered with %v", v)
	}
	if _, out = r.rpc(r.token, "nope", nil); out["error"] == nil {
		t.Error("unknown method must be an error")
	}
}

func TestMCPAccessModes(t *testing.T) {
	r := newMCPRig(t, okAgent)
	restart := map[string]any{"server": "WEB-1", "unit": "nginx.service", "action": "restart"}

	// Nobody configured it: read only.
	if out, bad := r.call("server_status", map[string]any{"server": "web-1"}); bad {
		t.Fatal(out)
	}
	<-r.calls
	for tool, args := range map[string]map[string]any{
		"service_action": restart,
		"read_file":      {"server": "web-1", "path": "/root/.env"},
		"run_command":    {"server": "web-1", "command": "id"},
	} {
		if _, bad := r.call(tool, args); !bad {
			t.Errorf("%s allowed on a read-only server", tool)
		}
	}
	r.untouched("a refused tool")

	r.allow(mcpCustom, "service_action")
	if out, bad := r.call("service_action", restart); bad {
		t.Fatal(out)
	}
	if c := <-r.calls; c.Method != "POST" || c.Path != "/api/services/systemd/nginx.service/restart" {
		t.Errorf("agent got %s %s", c.Method, c.Path)
	}
	if _, bad := r.call("server_status", map[string]any{"server": "web-1"}); !bad {
		t.Error("custom allows only what is ticked, reads included")
	}

	r.allow(mcpOff)
	if out, _ := r.call("list_servers", nil); out != "[]" {
		t.Errorf("a switched-off server is listed: %s", out)
	}
	if out, bad := r.call("server_status", map[string]any{"server": "web-1"}); !bad || !strings.Contains(out, "no server") {
		t.Errorf("off: %s", out)
	}
	for len(r.calls) > 0 { // refreshes
		<-r.calls
	}
}

func TestMCPListsOnlyUsableTools(t *testing.T) {
	r := newMCPRig(t, okAgent)
	names := func() string {
		_, out := r.rpc(r.token, "tools/list", nil)
		b, _ := json.Marshal(out)
		return string(b)
	}
	if l := names(); strings.Contains(l, `"run_command"`) || !strings.Contains(l, `"server_status"`) {
		t.Error("a read-only fleet must offer reads and no writes")
	}
	r.allow(mcpFull)
	if !strings.Contains(names(), `"run_command"`) {
		t.Error("full access must offer run_command")
	}
}

func TestMCPArgumentsCannotLeaveTheirRoute(t *testing.T) {
	r := newMCPRig(t, okAgent)
	r.allow(mcpCustom, "docker_action", "docker_logs", "service_action")
	for _, id := range []string{"*", "../../system", "a/b", "x?y", "x%2Fy", "x#y", "..", ""} {
		if _, bad := r.call("docker_action", map[string]any{"server": "web-1", "container": id, "action": "stop"}); !bad {
			t.Errorf("container %q accepted", id)
		}
	}
	for name, args := range map[string]map[string]any{
		"enum":    {"server": "web-1", "container": "a", "action": "exec"},
		"unknown": {"server": "web-1", "container": "a", "action": "stop", "force": true},
		"type":    {"server": "web-1", "container": 5, "action": "stop"},
		"missing": {"server": "web-1", "action": "stop"},
	} {
		if _, bad := r.call("docker_action", args); !bad {
			t.Errorf("%s: bad arguments accepted", name)
		}
	}
	r.untouched("a bad argument")
}

func TestMCPRunCommandAndItsLog(t *testing.T) {
	polls := 0
	r := newMCPRig(t, func(c shared.AgentCommand) (int, string) {
		if c.Method == "POST" {
			return 202, `{"running":true}`
		}
		if polls++; polls < 2 {
			return 200, `{"running":true}`
		}
		return 200, `{"running":false,"output":"hi","exit_code":0}`
	})
	r.allow(mcpFull)
	out, bad := r.call("run_command", map[string]any{"server": "web-1", "command": "echo hi"})
	if bad || !strings.Contains(out, `"output":"hi"`) {
		t.Fatal(out)
	}
	if _, bad = r.call("write_file", map[string]any{"server": "web-1", "path": "/etc/app.env", "content": "KEY=hunter2"}); bad {
		t.Fatal("write_file failed")
	}
	log := r.s.store.ListActions()
	if len(log) != 2 {
		t.Fatalf("want one entry per change, got %+v", log)
	}
	if a := log[0]; a.Actor != "claude" || a.Action != "run_command" || a.Detail != "command=echo hi" || !a.OK || a.VPSName != "web-1" {
		t.Errorf("log = %+v", a)
	}
	if d := log[1].Detail; strings.Contains(d, "hunter2") || !strings.Contains(d, "/etc/app.env") {
		t.Errorf("file contents belong out of the log: %q", d)
	}
}

func TestMCPReadAccessSeesNoProxySecrets(t *testing.T) {
	r := newMCPRig(t, func(shared.AgentCommand) (int, string) {
		return 200, `{"sites":[{"domain":"a.example","upstream":"http://u:pw-secret@10.0.0.2","raw_config":"basicauth pw-secret","basic_auth_hash":"pw-secret","headers":{"Authorization":"pw-secret"},"extra":{"x":"pw-secret"},"more":["http://u:a@pw-secret@h","u:pw/pw-secret@h:80","https://h/x?api_key=pw-secret&a=1"]}]}`
	})
	r.allow(mcpRead)
	if out, bad := r.call("proxy_status", map[string]any{"server": "web-1"}); bad || strings.Contains(out, "pw-secret") || !strings.Contains(out, "a.example") {
		t.Error(out)
	}
	r.allow(mcpFull)
	if out, _ := r.call("proxy_status", map[string]any{"server": "web-1"}); !strings.Contains(out, "pw-secret") {
		t.Error("full access edits the config, so it has to see it: " + out)
	}
}

func TestMCPJournalKeepsStartAndEnd(t *testing.T) {
	r := newMCPRig(t, okAgent)
	r.allow(mcpFull)
	r.call("write_file", map[string]any{"server": "web-1", "path": "/etc/app.env", "content": "KEY=hunter2"})
	b, err := os.ReadFile(filepath.Join(r.s.dataDir, "mcp-log.jsonl"))
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if err != nil || len(lines) != 2 || !strings.Contains(lines[0], `"started"`) || !strings.Contains(lines[0], "/etc/app.env") ||
		!strings.Contains(lines[1], `"ok"`) || strings.Contains(string(b), "hunter2") {
		t.Errorf("journal: %v %s", err, b)
	}
}

func TestMCPAgentErrorIsAnError(t *testing.T) {
	r := newMCPRig(t, func(shared.AgentCommand) (int, string) { return 400, `{"error":"rule 3 no longer exists"}` })
	r.allow(mcpFull)
	out, bad := r.call("delete_firewall_rule", map[string]any{"server": "web-1", "id": "3", "backend": "ufw"})
	if !bad || out != "rule 3 no longer exists" {
		t.Errorf("%v %q", bad, out)
	}
	if a := r.s.store.ListActions(); len(a) != 1 || a[0].OK {
		t.Errorf("a failed change is logged as failed: %+v", a)
	}
}

func TestMCPSettingsAPI(t *testing.T) {
	r := newMCPRig(t, okAgent)
	do := func(method, path, body string) (int, string) {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+strings.Repeat("p", 48))
		rec := httptest.NewRecorder()
		r.h.ServeHTTP(rec, req)
		b, _ := io.ReadAll(rec.Body)
		return rec.Code, string(b)
	}
	if code, b := do("PUT", "/api/mcp/access/"+r.vps, `{"mode":"custom","tools":["rm_rf"]}`); code != 400 {
		t.Error(code, b)
	}
	if code, b := do("PUT", "/api/mcp/access/"+r.vps, `{"mode":"root"}`); code != 400 {
		t.Error(code, b)
	}
	if code, b := do("PUT", "/api/mcp/access/"+r.vps, `{"mode":"custom","tools":["docker_logs"]}`); code != 200 {
		t.Error(code, b)
	}
	code, b := do("POST", "/api/mcp/clients", `{"name":"codex"}`)
	if code != 201 || !strings.Contains(b, "bcmcp_") {
		t.Error(code, b)
	}
	if code, _ = do("POST", "/api/mcp/clients", `{"name":"CODEX"}`); code != 400 {
		t.Error("two agents with one name cannot be told apart in the log")
	}
	_, b = do("GET", "/api/mcp", "")
	if strings.Contains(b, "bcmcp_") || strings.Contains(b, "hash") || !strings.Contains(b, `"mode":"custom"`) {
		t.Errorf("settings: %s", b)
	}
	// It all survives a restart.
	again, err := NewMCP(r.s.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if a := again.access(r.vps, false); a.Mode != mcpCustom || len(a.Tools) != 1 {
		t.Errorf("after restart: %+v", a)
	}
	if _, ok := again.authenticate(r.token); !ok {
		t.Error("the token stopped working after a restart")
	}
}

func TestMCPRunsOnSavedSSHHosts(t *testing.T) {
	r := newMCPRig(t, okAgent)
	host, port := fakeSSHServer(t, "pw", nil)
	v, err := r.s.sshHosts.Create(SSHHostInput{Label: "router", Host: host, Port: port, User: "tester", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"server": "router", "command": "uptime"}
	if _, bad := r.call("run_command", args); !bad {
		t.Fatal("an SSH host must start switched off")
	}
	_ = r.s.mcp.setAccess(v.ID, mcpAccess{Mode: mcpFull})
	out, bad := r.call("run_command", args)
	if bad || !strings.Contains(out, "ran:uptime") || !strings.Contains(out, `"exit_code":3`) {
		t.Fatalf("%v %s", bad, out)
	}
	if _, bad = r.call("server_status", map[string]any{"server": "router"}); !bad {
		t.Error("an SSH host has no agent to ask")
	}
}

// execFakeSSH answers "exec" on the fake SSH server.
func execFakeSSH(ch ssh.Channel, req *ssh.Request) {
	var p struct{ Command string }
	_ = ssh.Unmarshal(req.Payload, &p)
	_ = req.Reply(true, nil)
	_, _ = ch.Write([]byte("ran:" + p.Command))
	_, _ = ch.SendRequest("exit-status", false, binary.BigEndian.AppendUint32(nil, 3))
	_ = ch.Close()
}

func TestPanelTokenIsCreatedOnceAndChecked(t *testing.T) {
	dir := t.TempDir()
	a, err := loadPanelToken(dir)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := loadPanelToken(dir); a != b || len(a) < 32 {
		t.Fatalf("token changed across a restart: %q %q", a, b)
	}
	h := requirePanelToken(a, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	for path, want := range map[string]int{"/api/vps": 401, "/api/shutdown": 401, "/ws": 401, "/api/health": 200, "/agent/ws": 200, "/install": 200, "/api/health/../vps": 401} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != want {
			t.Errorf("%s without a token: %d, want %d", path, rec.Code, want)
		}
	}
}

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"beacle/shared"
	"golang.org/x/crypto/ssh"
)

// mcpParam is one argument of a tool. Type is a JSON Schema type.
type mcpParam struct {
	Name, Type, Desc string
	Required         bool
	Enum             []string
	Secret           bool // never written to the action log
}

// mcpTool is one thing an agent can do. Write marks what changes a server or
// reads what a read-only agent should not see (file contents).
type mcpTool struct {
	Name, Group, Desc string
	Write             bool
	OnSSH             bool // also works on a saved SSH host
	Params            []mcpParam
	Run               func(c *mcpCallCtx) (string, error)
}

func (t *mcpTool) schema() map[string]any {
	props, required := map[string]any{}, []string{}
	add := func(p mcpParam) {
		d := map[string]any{"type": p.Type, "description": p.Desc}
		if p.Enum != nil {
			d["enum"] = p.Enum
		}
		props[p.Name] = d
		if p.Required {
			required = append(required, p.Name)
		}
	}
	if t.Run != nil {
		add(mcpParam{Name: "server", Type: "string", Desc: "Server name or id from list_servers", Required: true})
	}
	for _, p := range t.Params {
		add(p)
	}
	return map[string]any{"type": "object", "properties": props, "required": required, "additionalProperties": false}
}

func findMCPTool(name string) *mcpTool {
	for i := range mcpTools {
		if mcpTools[i].Name == name {
			return &mcpTools[i]
		}
	}
	return nil
}

type mcpArgs map[string]any

func (a mcpArgs) str(k string) string {
	s, _ := a[k].(string)
	return s
}

func (a mcpArgs) num(k string, def, lo, hi int) int {
	f, ok := a[k].(float64)
	if !ok {
		return def
	}
	return min(max(int(f), lo), hi)
}

func (a mcpArgs) flag(k string) bool {
	b, _ := a[k].(bool)
	return b
}

// check matches the arguments against the tool, so a misspelt optional one
// is an error rather than silently ignored.
func (a mcpArgs) check(t *mcpTool) error {
	known := []string{}
	if t.Run != nil {
		known = append(known, "server")
		if a.str("server") == "" {
			return errors.New("missing argument: server")
		}
	}
	for _, p := range t.Params {
		known = append(known, p.Name)
		v, given := a[p.Name]
		if !given || v == nil {
			if p.Required {
				return fmt.Errorf("missing argument: %s", p.Name)
			}
			continue
		}
		var ok bool
		switch p.Type {
		case "string":
			_, ok = v.(string)
		case "integer":
			var f float64
			f, ok = v.(float64)
			ok = ok && f == float64(int64(f))
		case "boolean":
			_, ok = v.(bool)
		}
		if !ok {
			return fmt.Errorf("argument %s must be a %s", p.Name, p.Type)
		}
		if p.Enum != nil && !slices.Contains(p.Enum, a.str(p.Name)) {
			return fmt.Errorf("argument %s must be one of: %s", p.Name, strings.Join(p.Enum, ", "))
		}
	}
	for k := range a {
		if !slices.Contains(known, k) {
			return fmt.Errorf("unknown argument: %s", k)
		}
	}
	return nil
}

type mcpCtxKey struct{}

func fromMCP(ctx context.Context) bool { return ctx.Value(mcpCtxKey{}) != nil }

type mcpCallCtx struct {
	context.Context
	s      *Server
	target mcpTarget
	args   mcpArgs
}

const mcpOutputMax = 60 << 10

// mcpCall checks the tool against the server's access and runs it. Anything
// that can change the server is logged under the client's name, refusals by
// the agent included.
func (s *Server) mcpCall(ctx context.Context, client string, t *mcpTool, args mcpArgs) (string, error) {
	if err := args.check(t); err != nil {
		return "", err
	}
	if t.Run == nil {
		return s.mcpListServers(), nil
	}
	target, err := s.mcpFind(args.str("server"))
	if err != nil {
		return "", err
	}
	if target.SSH && !t.OnSSH {
		return "", fmt.Errorf("%s is a saved SSH host without a Beacle agent: only run_command works there", target.Name)
	}
	if !target.Access.allows(t) {
		return "", fmt.Errorf("%s is not allowed on %s (access: %s); the user can change this in Beacle, Settings, MCP",
			t.Name, target.Name, target.Access.Mode)
	}
	// The work outlives a client that hangs up: a half-finished change with
	// no log entry is the worst of both.
	call := &mcpCallCtx{context.WithValue(context.WithoutCancel(ctx), mcpCtxKey{}, client), s, target, args}
	var entry mcpEntry
	if t.Write {
		entry = mcpEntry{Time: time.Now().UTC(), ID: newID(), Client: client, Server: target.Name,
			ServerID: target.ID, Tool: t.Name, Args: mcpDetail(t, args, 16<<10), State: "started"}
		s.store.journal(entry)
	}
	out, err := t.Run(call)
	if t.Write {
		s.mcpLog(client, target, t, args, err == nil)
		entry.Time, entry.Args, entry.State = time.Now().UTC(), "", "ok"
		if err != nil {
			entry.State = "failed"
		}
		s.store.journal(entry)
	}
	if len(out) > mcpOutputMax {
		cut := out[:mcpOutputMax]
		for !utf8.ValidString(cut[len(cut)-min(4, len(cut)):]) && len(cut) > mcpOutputMax-4 {
			cut = cut[:len(cut)-1]
		}
		out = cut + "\n[cut: the full answer is " + strconv.Itoa(len(out)) + " bytes; narrow it down with filter or tail]"
	}
	return out, err
}

// mcpEntry is one line of the AI journal.
type mcpEntry struct {
	Time     time.Time `json:"time"`
	ID       string    `json:"id"` // the same on both lines of a call
	Client   string    `json:"client"`
	Server   string    `json:"server"`
	ServerID string    `json:"server_id"`
	Tool     string    `json:"tool"`
	Args     string    `json:"args,omitempty"`
	State    string    `json:"state"`
}

// mcpDetail is a call's arguments for a log, without the secret ones.
func mcpDetail(t *mcpTool, args mcpArgs, max int) string {
	var parts []string
	for _, p := range t.Params {
		v, given := args[p.Name]
		if !given {
			continue
		}
		if p.Secret {
			v = "(not logged)"
		}
		parts = append(parts, fmt.Sprintf("%s=%v", p.Name, v))
	}
	return strings.ToValidUTF8(string(truncate([]byte(strings.Join(parts, " ")), max)), "")
}

func (s *Server) mcpLog(client string, target mcpTarget, t *mcpTool, args mcpArgs, ok bool) {
	a := s.store.AddAction(shared.ActionLog{VPSID: target.ID, VPSName: target.Name,
		Action: t.Name, Detail: mcpDetail(t, args, 1000), Actor: client, OK: ok})
	s.hub.Broadcast(shared.WSActionLog, a)
}

func (s *Server) mcpListServers() string {
	type row struct {
		Name     string   `json:"name"`
		ID       string   `json:"id"`
		Kind     string   `json:"kind"`
		Access   mcpMode  `json:"access"`
		Tools    []string `json:"tools,omitempty"`
		Status   string   `json:"status,omitempty"`
		PublicIP string   `json:"public_ip,omitempty"`
		Tags     []string `json:"tags,omitempty"`
	}
	rows := []row{}
	for _, t := range s.mcpTargets() {
		if t.Access.Mode == mcpOff {
			continue
		}
		r := row{Name: t.Name, ID: t.ID, Kind: "beacle agent", Access: t.Access.Mode, Tools: t.Access.Tools,
			Status: string(t.VPS.Status), PublicIP: t.VPS.PublicIP, Tags: t.VPS.Tags}
		if t.SSH {
			r.Kind = "ssh host, run_command only"
		}
		rows = append(rows, r)
	}
	b, _ := json.Marshal(rows)
	return string(b)
}

// agent calls the server's agent the way the panel does: same proxy, same
// timeouts, same reboot marker and refresh.
func (c *mcpCallCtx) agent(method, rest string, query url.Values, body any) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(c, method, "http://beacle/", rd)
	if err != nil {
		return nil, err
	}
	req.URL.RawQuery = query.Encode()
	req.SetPathValue("id", c.target.ID)
	req.SetPathValue("rest", rest)
	rec := httptest.NewRecorder()
	c.s.handleAgentProxy(rec, req)
	out := rec.Body.Bytes()
	if rec.Code >= 400 {
		var e shared.APIError
		if json.Unmarshal(out, &e) == nil && e.Error != "" {
			return nil, errors.New(e.Error)
		}
		return nil, fmt.Errorf("the server answered %d", rec.Code)
	}
	return out, nil
}

// mcpSegment is what may stand in an agent path: container ids and names,
// unit names, cron and proxy ids. No slash, "%", "?" or "#", so an argument
// cannot turn into another route.
var mcpSegment = regexp.MustCompile(`^[A-Za-z0-9_@:.\\-]{1,255}$`)

func (c *mcpCallCtx) seg(k string) (string, error) {
	v := c.args.str(k)
	if !mcpSegment.MatchString(v) || strings.Trim(v, ".") == "" {
		return "", fmt.Errorf("argument %s has characters that are not allowed", k)
	}
	return v, nil
}

// filterJSON keeps the elements of a JSON array that contain needle.
func filterJSON(b []byte, needle string) string {
	var rows []json.RawMessage
	if needle == "" || json.Unmarshal(b, &rows) != nil {
		return string(b)
	}
	needle = strings.ToLower(needle)
	kept := []json.RawMessage{}
	for _, r := range rows {
		if strings.Contains(strings.ToLower(string(r)), needle) {
			kept = append(kept, r)
		}
	}
	out, _ := json.Marshal(kept)
	return string(out)
}

// plainLogs unwraps {"logs": "..."}: escaped newlines cost an agent tokens.
func plainLogs(b []byte) string {
	var l struct {
		Logs *string `json:"logs"`
	}
	if json.Unmarshal(b, &l) == nil && l.Logs != nil {
		return *l.Logs
	}
	return string(b)
}

var filterParam = mcpParam{Name: "filter", Type: "string", Desc: "Keep only entries containing this text"}

// get is a tool that reads one agent route.
func get(rest string) func(c *mcpCallCtx) (string, error) {
	return func(c *mcpCallCtx) (string, error) {
		b, err := c.agent("GET", rest, nil, nil)
		return filterJSON(b, c.args.str("filter")), err
	}
}

// proxyStatus keeps passwords, their hashes and the config blocks that hold
// them from an agent that may look at the proxy but not edit it.
func proxyStatus(c *mcpCallCtx) (string, error) {
	b, err := c.agent("GET", "proxy", nil, nil)
	if err != nil || c.target.Access.allows(&mcpTool{Name: "edit_proxy_site", Write: true}) {
		return string(b), err
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return "", errors.New("the server's answer about the proxy cannot be read")
	}
	dropProxySecrets(v)
	b, err = json.Marshal(v)
	return string(b), err
}

var (
	// A password can hold "@" and "/", so everything up to the last "@" goes.
	urlPassword = regexp.MustCompile(`(//)[^\s"]*@|[^\s/"':=]+:[^/\s"'][^\s"']*@`)
	urlSecret   = regexp.MustCompile(`(?i)([?&][\w.-]*(?:token|key|secret|pass|auth|sig)[\w.-]*=)[^&\s"]+`)
)

func scrubURL(s string) string {
	return urlSecret.ReplaceAllString(urlPassword.ReplaceAllString(s, "$1"), "${1}***")
}

func dropProxySecrets(v any) {
	switch x := v.(type) {
	case map[string]any:
		for _, k := range []string{"raw_config", "basic_auth_hash", "headers", "extra"} {
			delete(x, k)
		}
		for k, child := range x {
			if s, ok := child.(string); ok {
				x[k] = scrubURL(s)
			}
			dropProxySecrets(child)
		}
	case []any:
		for i, child := range x {
			if s, ok := child.(string); ok {
				x[i] = scrubURL(s)
			}
			dropProxySecrets(child)
		}
	}
}

// act is a tool that sends one request built from its arguments; route parts
// starting with ":" are arguments.
func act(method, route string, body func(a mcpArgs) any) func(c *mcpCallCtx) (string, error) {
	return func(c *mcpCallCtx) (string, error) {
		parts := strings.Split(route, "/")
		for i, p := range parts {
			if strings.HasPrefix(p, ":") {
				v, err := c.seg(p[1:])
				if err != nil {
					return "", err
				}
				parts[i] = v
			}
		}
		var b any
		if body != nil {
			b = body(c.args)
		}
		out, err := c.agent(method, strings.Join(parts, "/"), nil, b)
		return string(out), err
	}
}

var dbEngineParam = mcpParam{Name: "engine", Type: "string", Desc: "Engine id from list_databases", Required: true}

var dbAccessParams = []mcpParam{
	dbEngineParam,
	{Name: "name", Type: "string", Desc: "User name", Required: true},
	{Name: "database", Type: "string", Desc: "Database name", Required: true},
	{Name: "level", Type: "string", Desc: "What the user may do", Required: true, Enum: []string{shared.DBNone, shared.DBRead, shared.DBFull}},
}

func dbUserBody(a mcpArgs) any {
	return shared.DBUserRequest{Name: a.str("name"), Access: []shared.DBGrant{{Database: a.str("database"), Level: a.str("level")}}}
}

func cronSpec(a mcpArgs) any {
	return shared.CronEntrySpec{Minute: a.str("minute"), Hour: a.str("hour"), DayMonth: a.str("day_month"),
		Month: a.str("month"), DayWeek: a.str("day_week"), Command: a.str("command")}
}

var cronParams = []mcpParam{
	{Name: "minute", Type: "string", Desc: "Cron minute field", Required: true},
	{Name: "hour", Type: "string", Desc: "Cron hour field", Required: true},
	{Name: "day_month", Type: "string", Desc: "Cron day of month field", Required: true},
	{Name: "month", Type: "string", Desc: "Cron month field", Required: true},
	{Name: "day_week", Type: "string", Desc: "Cron day of week field", Required: true},
	{Name: "command", Type: "string", Desc: "Command to run", Required: true},
}

func proxySpec(a mcpArgs) any {
	return shared.ProxySiteRequest{Domain: a.str("domain"), Upstream: a.str("upstream"), EnableSSL: a.flag("ssl")}
}

var mcpBanParams = []mcpParam{
	{Name: "address", Type: "string", Desc: "IP address or CIDR", Required: true},
	{Name: "jail", Type: "string", Desc: "Jail name from security_overview, usually sshd", Required: true},
}

func mcpBan(a mcpArgs) any { return shared.Ban{Address: a.str("address"), Jail: a.str("jail")} }

// mcpTools is every tool, in the order Settings shows them.
var mcpTools = []mcpTool{
	{Name: "list_servers", Group: "system", Desc: "Servers you may use, with your access to each: read, full, or custom with the tools listed."},

	{Name: "server_status", Group: "system", Desc: "CPU, memory, disks, load, uptime and OS of a server.", Run: get("system")},
	{Name: "list_processes", Group: "system", Desc: "Running processes.", Params: []mcpParam{filterParam}, Run: get("system/processes")},
	{Name: "list_ports", Group: "system", Desc: "Listening ports and what listens on them.", Params: []mcpParam{filterParam}, Run: get("system/ports")},
	{Name: "list_alerts", Group: "system", Desc: "Beacle's alerts for a server.", Run: mcpAlerts},
	{Name: "list_updates", Group: "system", Desc: "Pending OS package updates.", Run: get("system/updates")},
	{Name: "system_logs", Group: "system", Desc: "System logs. Without id: the logs there are. With id: its last lines.", Params: []mcpParam{
		{Name: "id", Type: "string", Desc: "Log id from a call without it"},
		{Name: "tail", Type: "integer", Desc: "Lines, default 200"},
		{Name: "grep", Type: "string", Desc: "Only lines containing this"},
	}, Run: func(c *mcpCallCtx) (string, error) {
		if c.args.str("id") == "" {
			return get("system/logs")(c)
		}
		id, err := c.seg("id")
		if err != nil {
			return "", err
		}
		b, err := c.agent("GET", "system/logs/"+id, url.Values{
			"tail": {strconv.Itoa(c.args.num("tail", 200, 1, 5000))}, "grep": {c.args.str("grep")}}, nil)
		return plainLogs(b), err
	}},
	{Name: "kill_process", Group: "system", Write: true, Desc: "Send a signal to a process.", Params: []mcpParam{
		{Name: "pid", Type: "integer", Desc: "Process id", Required: true},
		{Name: "signal", Type: "string", Desc: "Default term", Enum: []string{"term", "kill"}},
	}, Run: func(c *mcpCallCtx) (string, error) {
		b, err := c.agent("POST", "system/processes/"+strconv.Itoa(c.args.num("pid", 0, 0, 1<<31-1))+"/kill", nil,
			shared.KillProcessRequest{Signal: c.args.str("signal")})
		return string(b), err
	}},
	{Name: "apply_updates", Group: "system", Write: true, Desc: "Start installing the pending OS updates in the background.", Run: act("POST", "system/updates/apply", nil)},
	{Name: "reboot", Group: "system", Write: true, Desc: "Reboot the server. restore starts what was running again.", Params: []mcpParam{
		{Name: "restore", Type: "boolean", Desc: "Start screen and nohup jobs again after the reboot"},
	}, Run: act("POST", "system/reboot", func(a mcpArgs) any { return shared.RebootRequest{Restore: a.flag("restore")} })},

	{Name: "run_command", Group: "shell", Write: true, OnSSH: true, Desc: "Run one shell command line. On a server with a Beacle agent it runs as the agent (root on a normal install) and may keep going past `wait`: the answer then has a command_id for command_result. One command at a time per server. For a longer script, write_file it first.", Params: []mcpParam{
		{Name: "command", Type: "string", Desc: "A single line, up to 4096 bytes", Required: true},
		{Name: "wait", Type: "integer", Desc: "Seconds to wait for it to finish, 1-300, default 45"},
	}, Run: mcpRunCommand},
	{Name: "command_result", Group: "shell", Write: true, Desc: "Output of a run_command that was still running.", Params: []mcpParam{
		{Name: "command_id", Type: "string", Desc: "From run_command", Required: true},
	}, Run: act("GET", "system/command/:command_id", nil)},
	{Name: "create_ssh_login", Group: "shell", Write: true, Desc: "Create a temporary SSH account that deletes itself. The answer has the user, password, address and port.", Params: []mcpParam{
		{Name: "minutes", Type: "integer", Desc: "How long it lives, 5-1440", Required: true},
		{Name: "sudo", Type: "boolean", Desc: "Allow sudo"},
	}, Run: func(c *mcpCallCtx) (string, error) {
		b, err := c.agent("POST", "ssh/temp-logins", nil,
			shared.TempLoginRequest{Minutes: c.args.num("minutes", 60, 5, 1440), Sudo: c.args.flag("sudo")})
		if err != nil {
			return "", err
		}
		var l map[string]any
		if err := json.Unmarshal(b, &l); err != nil {
			return "", err
		}
		l["host"], l["public_ip"] = c.target.VPS.Host, c.target.VPS.PublicIP
		b, err = json.Marshal(l)
		return string(b), err
	}},
	{Name: "delete_ssh_login", Group: "shell", Write: true, Desc: "Delete a temporary SSH account before it expires.", Params: []mcpParam{
		{Name: "user", Type: "string", Desc: "User from create_ssh_login", Required: true},
	}, Run: act("DELETE", "ssh/temp-logins/:user", nil)},

	{Name: "list_docker", Group: "docker", Desc: "Containers, or images, or Compose projects.", Params: []mcpParam{
		{Name: "what", Type: "string", Desc: "Default containers", Enum: []string{"containers", "images", "compose"}}, filterParam,
	}, Run: func(c *mcpCallCtx) (string, error) {
		what := c.args.str("what")
		if what == "" {
			what = "containers"
		}
		return get("docker/" + what)(c)
	}},
	{Name: "docker_logs", Group: "docker", Desc: "Last log lines of a container.", Params: []mcpParam{
		{Name: "container", Type: "string", Desc: "Container id", Required: true},
		{Name: "tail", Type: "integer", Desc: "Lines, default 200"},
	}, Run: mcpLogs("docker/containers/", "container", "tail")},
	{Name: "docker_action", Group: "docker", Write: true, Desc: "Start, stop, restart or remove a container.", Params: []mcpParam{
		{Name: "container", Type: "string", Desc: "Container id", Required: true},
		{Name: "action", Type: "string", Desc: "What to do", Required: true, Enum: []string{"start", "stop", "restart", "remove"}},
	}, Run: act("POST", "docker/containers/:container/:action", nil)},
	{Name: "docker_exec", Group: "docker", Write: true, Desc: "Run a command inside a container.", Params: []mcpParam{
		{Name: "container", Type: "string", Desc: "Container id", Required: true},
		{Name: "command", Type: "string", Desc: "Shell command", Required: true},
	}, Run: act("POST", "docker/containers/:container/exec", func(a mcpArgs) any { return shared.DockerExecRequest{Command: a.str("command")} })},
	{Name: "compose_action", Group: "docker", Write: true, Desc: "Act on a Compose project. up pulls first.", Params: []mcpParam{
		{Name: "project", Type: "string", Desc: "Project name", Required: true},
		{Name: "action", Type: "string", Desc: "What to do", Required: true, Enum: []string{"restart", "up", "down", "pull"}},
	}, Run: act("POST", "docker/compose/:project/:action", nil)},

	{Name: "list_services", Group: "services", Desc: "systemd units, screen sessions or nohup jobs.", Params: []mcpParam{
		{Name: "kind", Type: "string", Desc: "Default systemd", Enum: []string{"systemd", "screen", "nohup"}}, filterParam,
	}, Run: func(c *mcpCallCtx) (string, error) { return get("services/" + mcpKind(c))(c) }},
	{Name: "service_logs", Group: "services", Desc: "Last log lines of a systemd unit, screen session or nohup job.", Params: []mcpParam{
		{Name: "name", Type: "string", Desc: "Unit, session or job name", Required: true},
		{Name: "kind", Type: "string", Desc: "Default systemd", Enum: []string{"systemd", "screen", "nohup"}},
		{Name: "lines", Type: "integer", Desc: "systemd only, default 200"},
	}, Run: func(c *mcpCallCtx) (string, error) { return mcpLogs("services/"+mcpKind(c)+"/", "name", "lines")(c) }},
	{Name: "service_action", Group: "services", Write: true, Desc: "Start, stop or restart a systemd unit.", Params: []mcpParam{
		{Name: "unit", Type: "string", Desc: "Unit name", Required: true},
		{Name: "action", Type: "string", Desc: "What to do", Required: true, Enum: []string{"start", "stop", "restart"}},
	}, Run: act("POST", "services/systemd/:unit/:action", nil)},

	{Name: "list_cron", Group: "cron", Desc: "Cron jobs.", Run: get("system/cron")},
	{Name: "add_cron", Group: "cron", Write: true, Desc: "Add a cron job.", Params: cronParams, Run: act("POST", "system/cron", cronSpec)},
	{Name: "update_cron", Group: "cron", Write: true, Desc: "Replace a cron job.",
		Params: append([]mcpParam{{Name: "id", Type: "string", Desc: "Id from list_cron", Required: true}}, cronParams...),
		Run:    act("PUT", "system/cron/:id", cronSpec)},
	{Name: "delete_cron", Group: "cron", Write: true, Desc: "Delete a cron job.", Params: []mcpParam{
		{Name: "id", Type: "string", Desc: "Id from list_cron", Required: true},
	}, Run: act("DELETE", "system/cron/:id", nil)},

	{Name: "network_info", Group: "network", Desc: "Network interfaces with traffic since boot, DNS servers with their answer time (-1: no answer), and routes.", Run: get("network")},
	{Name: "port_exposure", Group: "network", Desc: "Listening ports and who can reach each one, worked out from the address and the firewall rules. A firewall at the hosting provider is not visible; firewall_status says when there is one (cloud).", Params: []mcpParam{filterParam}, Run: get("network/ports")},
	{Name: "list_connections", Group: "network", Desc: "Open TCP connections by address.", Params: []mcpParam{filterParam}, Run: get("network/connections")},

	{Name: "security_overview", Group: "security", Desc: "SSH logins and failed attempts, Fail2Ban rules and bans, users who can sign in and their SSH keys.", Run: get("security")},
	{Name: "ban_address", Group: "security", Write: true, Desc: "Ban an address with Fail2Ban. One that someone is signed in from over SSH is refused.", Params: mcpBanParams,
		Run: act("POST", "security/bans", mcpBan)},
	{Name: "unban_address", Group: "security", Write: true, Desc: "Lift a Fail2Ban ban.", Params: mcpBanParams,
		Run: act("POST", "security/bans/delete", mcpBan)},

	{Name: "firewall_status", Group: "firewall", Desc: "The active firewall (ufw, firewalld, iptables, nftables), its rules and default policy. cloud (oracle, google, aws) means the provider has its own firewall in front of the server: a port also has to be opened in its panel, by the user, because Beacle cannot see or change that.", Run: get("firewall/status")},
	{Name: "add_firewall_rule", Group: "firewall", Write: true, Desc: "Allow or deny a port or an address. Rules that would cut off SSH or Beacle are refused.", Params: []mcpParam{
		{Name: "action", Type: "string", Desc: "allow or deny", Required: true, Enum: []string{"allow", "deny"}},
		{Name: "port", Type: "string", Desc: "80 or 8000-8010; empty only to deny an address"},
		{Name: "proto", Type: "string", Desc: "Default tcp", Enum: []string{"tcp", "udp"}},
		{Name: "source", Type: "string", Desc: "Only from this IP or CIDR"},
		{Name: "ipv6", Type: "boolean", Desc: "iptables only: add an IPv6 rule (firewall_status has has_ipv6 and rules6). ufw and firewalld rules already count for both"},
	}, Run: func(c *mcpCallCtx) (string, error) {
		spec := shared.FirewallRuleSpec{Action: c.args.str("action"), Port: c.args.str("port"), Proto: c.args.str("proto"), Source: c.args.str("source"), IPv6: c.args.flag("ipv6")}
		if spec.Proto == "" {
			spec.Proto = "tcp"
		}
		b, err := c.agent("POST", "firewall/"+spec.Action, nil, spec)
		return string(b), err
	}},
	{Name: "delete_firewall_rule", Group: "firewall", Write: true, Desc: "Delete a rule. Ids are positions: read firewall_status again after every change. A rule that keeps SSH or Beacle reachable can only be deleted by the user.", Params: []mcpParam{
		{Name: "id", Type: "string", Desc: "Rule id from firewall_status", Required: true},
		{Name: "backend", Type: "string", Desc: "backend from the same firewall_status", Required: true},
	}, Run: act("POST", "firewall/delete", func(a mcpArgs) any {
		return shared.FirewallDeleteRequest{ID: a.str("id"), Backend: a.str("backend")}
	})},

	{Name: "list_databases", Group: "databases", Desc: "Database servers (PostgreSQL, MariaDB, MySQL) on a server, their backups and jobs. With engine: its databases, users and who has access to what.", Params: []mcpParam{
		{Name: "engine", Type: "string", Desc: "Engine id from the list without it"},
	}, Run: func(c *mcpCallCtx) (string, error) {
		if c.args.str("engine") == "" {
			return get("databases")(c)
		}
		return act("GET", "databases/engine/:engine", nil)(c)
	}},
	{Name: "create_database", Group: "databases", Write: true, Desc: "Create a database. new_user makes its owner too and returns the password, once.", Params: []mcpParam{
		dbEngineParam,
		{Name: "name", Type: "string", Desc: "Database name", Required: true},
		{Name: "owner", Type: "string", Desc: "User who gets full access"},
		{Name: "new_user", Type: "boolean", Desc: "Create that user"},
	}, Run: act("POST", "databases/engine/:engine/databases", func(a mcpArgs) any {
		return shared.DBCreateRequest{Name: a.str("name"), Owner: a.str("owner"), NewUser: a.flag("new_user")}
	})},
	{Name: "create_database_user", Group: "databases", Write: true, Desc: "Create a user with access to one database; returns the password, once.", Params: dbAccessParams,
		Run: act("POST", "databases/engine/:engine/users", dbUserBody)},
	{Name: "set_database_access", Group: "databases", Write: true, Desc: "Change what an existing user may do in a database.", Params: dbAccessParams,
		Run: act("POST", "databases/engine/:engine/users/access", dbUserBody)},
	{Name: "backup_database", Group: "databases", Write: true, Desc: "Start a backup to a file on the same server. Returns a job; list_databases shows how it goes.", Params: []mcpParam{
		dbEngineParam,
		{Name: "database", Type: "string", Desc: "Database name", Required: true},
		{Name: "folder", Type: "string", Desc: "Default " + shared.DBBackupDir},
	}, Run: act("POST", "databases/engine/:engine/backup", func(a mcpArgs) any {
		return shared.DBBackupRequest{Database: a.str("database"), Dir: a.str("folder")}
	})},
	{Name: "restore_database", Group: "databases", Write: true, Desc: "Start a restore from a backup Beacle made on this server. With replace the database goes back to the backup (its current state is saved first); without it the data goes into a new database.", Params: []mcpParam{
		dbEngineParam,
		{Name: "path", Type: "string", Desc: "Backup path from list_databases", Required: true},
		{Name: "database", Type: "string", Desc: "Database to replace, or the name of the new one", Required: true},
		{Name: "replace", Type: "boolean", Desc: "Replace an existing database"},
	}, Run: act("POST", "databases/engine/:engine/restore", func(a mcpArgs) any {
		return shared.DBRestoreRequest{Path: a.str("path"), Database: a.str("database"), Replace: a.flag("replace"), OwnOnly: true}
	})},
	{Name: "delete_database", Group: "databases", Write: true, Desc: "Delete a database. A backup is made first; without it nothing is deleted.", Params: []mcpParam{
		dbEngineParam,
		{Name: "name", Type: "string", Desc: "Database name", Required: true},
	}, Run: act("POST", "databases/engine/:engine/databases/delete", func(a mcpArgs) any {
		return map[string]string{"name": a.str("name")}
	})},

	{Name: "proxy_status", Group: "proxy", Desc: "The reverse proxy, its sites and certificates. Without access to edit sites the config text and passwords are left out.", Run: proxyStatus},
	{Name: "add_proxy_site", Group: "proxy", Write: true, Desc: "Publish a local service under a domain.", Params: []mcpParam{
		{Name: "domain", Type: "string", Desc: "Domain", Required: true},
		{Name: "upstream", Type: "string", Desc: "Where it goes, e.g. 127.0.0.1:3000", Required: true},
		{Name: "ssl", Type: "boolean", Desc: "Get a certificate"},
	}, Run: act("POST", "proxy/sites", proxySpec)},
	{Name: "edit_proxy_site", Group: "proxy", Write: true, Desc: "Replace a site's config block.", Params: []mcpParam{
		{Name: "id", Type: "string", Desc: "Site id from proxy_status", Required: true},
		{Name: "config", Type: "string", Desc: "The new block, in the proxy's own syntax", Required: true, Secret: true},
	}, Run: act("PUT", "proxy/raw", func(a mcpArgs) any { return shared.ProxyRawRequest{ID: a.str("id"), Raw: a.str("config")} })},
	{Name: "delete_proxy_site", Group: "proxy", Write: true, Desc: "Remove a site.", Params: []mcpParam{
		{Name: "id", Type: "string", Desc: "Site id from proxy_status", Required: true},
	}, Run: act("DELETE", "proxy/sites/:id", nil)},

	{Name: "list_files", Group: "files", Desc: "List a directory.", Params: []mcpParam{
		{Name: "path", Type: "string", Desc: "Absolute path", Required: true},
		{Name: "hidden", Type: "boolean", Desc: "Include dotfiles"},
	}, Run: func(c *mcpCallCtx) (string, error) {
		b, err := c.agent("GET", "fs/dir", mcpFSQuery(c), nil)
		return string(b), err
	}},
	// A write for the same reason as read_file: it shows lines of what it reads as root.
	{Name: "search_files", Group: "files", Write: true, Desc: "Search for text inside files under a directory.", Params: []mcpParam{
		{Name: "path", Type: "string", Desc: "Absolute path to search in", Required: true},
		{Name: "query", Type: "string", Desc: "Text to look for", Required: true},
		{Name: "hidden", Type: "boolean", Desc: "Include dotfiles"},
	}, Run: func(c *mcpCallCtx) (string, error) {
		q := mcpFSQuery(c)
		q.Set("q", c.args.str("query"))
		b, err := c.agent("GET", "fs/search", q, nil)
		return string(b), err
	}},
	// Counted as a write on purpose: the agent reads as root, and a
	// read-only AI has no business with .env files and private keys.
	{Name: "read_file", Group: "files", Write: true, Desc: "Read a text file, 48 KiB at a time. The answer starts with its size and version.", Params: []mcpParam{
		{Name: "path", Type: "string", Desc: "Absolute path", Required: true},
		{Name: "offset", Type: "integer", Desc: "Byte to start from"},
	}, Run: func(c *mcpCallCtx) (string, error) {
		f, data, err := mcpReadFile(c, c.args.num("offset", 0, 0, 1<<40), 48<<10)
		if err != nil {
			return "", err
		}
		if f.Binary {
			return "", fmt.Errorf("%s is a binary file (%d bytes)", f.Path, f.Size)
		}
		head := fmt.Sprintf("size=%d version=%s", f.Size, f.Version)
		if !f.EOF {
			head += fmt.Sprintf(" next_offset=%d", f.Offset+int64(len(data)))
		}
		return head + "\n\n" + strings.ToValidUTF8(string(data), "\uFFFD"), nil
	}},
	{Name: "write_file", Group: "files", Write: true, Desc: "Create a text file, or replace one when given the version read_file showed.", Params: []mcpParam{
		{Name: "path", Type: "string", Desc: "Absolute path", Required: true},
		{Name: "content", Type: "string", Desc: "The whole new content, up to 2 MiB", Required: true, Secret: true},
		{Name: "version", Type: "string", Desc: "Version of the file being replaced; leave out for a new file"},
	}, Run: act("PUT", "fs/write", func(a mcpArgs) any {
		return shared.FSWriteRequest{Path: a.str("path"), Content: a.str("content"), Version: a.str("version")}
	})},
	{Name: "make_directory", Group: "files", Write: true, Desc: "Create a directory.", Params: []mcpParam{
		{Name: "path", Type: "string", Desc: "Absolute path", Required: true},
	}, Run: act("POST", "fs/mkdir", func(a mcpArgs) any { return shared.FSPathRequest{Path: a.str("path")} })},
	{Name: "move_file", Group: "files", Write: true, Desc: "Rename or move a file or directory. Never overwrites.", Params: []mcpParam{
		{Name: "from", Type: "string", Desc: "Absolute path", Required: true},
		{Name: "to", Type: "string", Desc: "Absolute path", Required: true},
	}, Run: act("POST", "fs/rename", func(a mcpArgs) any { return shared.FSRenameRequest{From: a.str("from"), To: a.str("to")} })},
	{Name: "delete_file", Group: "files", Write: true, Desc: "Delete a file or directory. There is no trash.", Params: []mcpParam{
		{Name: "path", Type: "string", Desc: "Absolute path", Required: true},
		{Name: "recursive", Type: "boolean", Desc: "Needed for a directory that is not empty"},
	}, Run: act("POST", "fs/delete", func(a mcpArgs) any { return shared.FSPathRequest{Path: a.str("path"), Recursive: a.flag("recursive")} })},
}

func mcpKind(c *mcpCallCtx) string {
	if k := c.args.str("kind"); k != "" {
		return k
	}
	return "systemd"
}

func mcpFSQuery(c *mcpCallCtx) url.Values {
	q := url.Values{"path": {c.args.str("path")}}
	if c.args.flag("hidden") {
		q.Set("hidden", "1")
	}
	return q
}

func mcpLogs(prefix, name, lines string) func(c *mcpCallCtx) (string, error) {
	return func(c *mcpCallCtx) (string, error) {
		id, err := c.seg(name)
		if err != nil {
			return "", err
		}
		b, err := c.agent("GET", prefix+id+"/logs", url.Values{lines: {strconv.Itoa(c.args.num(lines, 200, 1, 5000))}}, nil)
		return plainLogs(b), err
	}
}

func mcpAlerts(c *mcpCallCtx) (string, error) {
	out := []shared.Alert{}
	for _, a := range c.s.store.ListAlerts() {
		if a.VPSID == c.target.ID {
			out = append(out, a)
		}
	}
	b, err := json.Marshal(out)
	return string(b), err
}

func mcpReadFile(c *mcpCallCtx, offset, limit int) (shared.FSReadResponse, []byte, error) {
	var f shared.FSReadResponse
	b, err := c.agent("GET", "fs/read", url.Values{"path": {c.args.str("path")},
		"offset": {strconv.Itoa(offset)}, "limit": {strconv.Itoa(limit)}}, nil)
	if err != nil {
		return f, nil, err
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return f, nil, err
	}
	data, err := base64.StdEncoding.DecodeString(f.Data)
	return f, data, err
}

func mcpRunCommand(c *mcpCallCtx) (string, error) {
	wait := time.Duration(c.args.num("wait", 45, 1, 300)) * time.Second
	if c.target.SSH {
		return c.s.sshHosts.run(c.target.ID, c.args.str("command"), wait)
	}
	raw := make([]byte, 16)
	_, _ = rand.Read(raw)
	id := hex.EncodeToString(raw)
	if _, err := c.agent("POST", "system/command/"+id, nil, map[string]string{"command": c.args.str("command")}); err != nil {
		return "", err
	}
	deadline := time.Now().Add(wait)
	var lastErr error
	for pause := 150 * time.Millisecond; ; pause = min(pause*2, 2*time.Second) {
		time.Sleep(pause)
		b, err := c.agent("GET", "system/command/"+id, nil, nil)
		// The tunnel may drop under the command (it can be updating it), so
		// a failed poll is not the end while there is time left.
		lastErr = err
		var st shared.ShellCommandStatus
		if err == nil && json.Unmarshal(b, &st) == nil && !st.Running {
			return string(b), nil
		}
		if time.Now().After(deadline) {
			break
		}
	}
	msg := "still running"
	if lastErr != nil {
		msg = "started, but the server stopped answering: " + lastErr.Error()
	}
	b, _ := json.Marshal(map[string]any{"running": true, "command_id": id, "note": msg + "; ask command_result later"})
	return string(b), nil
}

const sshOutputMax = 32 << 10

// cappedBuffer keeps the first sshOutputMax bytes; the session's stdout and
// stderr copiers both write to it.
type cappedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	truncated bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(p)
	if room := sshOutputMax - b.buf.Len(); n > room {
		b.truncated = true
		p = p[:room]
	}
	b.buf.Write(p)
	return n, nil
}

// run executes one command on a saved SSH host. The secrets stay here.
func (h *SSHHosts) run(id, command string, wait time.Duration) (string, error) {
	if strings.TrimSpace(command) == "" || len(command) > 4096 || strings.ContainsAny(command, "\x00\r\n") {
		return "", errors.New("enter a single non-empty command of up to 4096 bytes")
	}
	host, err := h.secrets(id)
	if err != nil {
		return "", err
	}
	client, err := h.dial(host)
	if err != nil {
		return "", err
	}
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	out := &cappedBuffer{}
	sess.Stdout, sess.Stderr = out, out
	if err := sess.Start(command); err != nil {
		return "", err
	}
	done := make(chan error, 1)
	go func() { done <- sess.Wait() }()
	res := shared.ShellCommandStatus{}
	select {
	case err = <-done:
		var exit *ssh.ExitError
		switch {
		case err == nil:
			res.ExitCode = new(int)
		case errors.As(err, &exit):
			code := exit.ExitStatus()
			res.ExitCode = &code
		default:
			res.Error = err.Error()
		}
	case <-time.After(wait):
		_ = sess.Signal(ssh.SIGKILL)
		res.Error = fmt.Sprintf("stopped waiting after %s and closed the session; the command may still be running", wait)
	}
	out.mu.Lock()
	defer out.mu.Unlock()
	res.Output, res.Truncated = strings.ToValidUTF8(out.buf.String(), "\uFFFD"), out.truncated
	b, err := json.Marshal(res)
	return string(b), err
}

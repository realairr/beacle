//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"beacle/shared"
)

// Firewall management with an SSH guard. Backends are picked in order:
// ufw → firewalld → iptables (which on modern distros fronts nftables via
// the compatibility wrapper, so it covers "nft" systems with a stable CLI).
// A host with only the raw nft CLI gets a read-only listing — inventing our
// own table there would either do nothing (no jump from the base chain) or
// fight the admin's ruleset, and a firewall tool must never do either.
//
// The guard: SSH ports (sshd config + live sessions, 22 always) and the
// agent's own port can never be denied to the world, and deleting an allow
// that covers them needs an explicit force. Everything is validated again at
// apply time, not just in the panel.

var fwMu sync.Mutex

const (
	fwBackendNone      = "none"
	fwBackendUFW       = "ufw"
	fwBackendFirewalld = "firewalld"
	fwBackendIptables  = "iptables"
	fwBackendNFT       = "nftables"
)

// detectFirewall picks the firewall that is filtering, not merely installed:
// Oracle's Ubuntu images ship ufw switched off next to a live iptables
// ruleset, and showing ufw there hid every rule that mattered. With nothing
// active the first installed one is offered, so it can be set up.
func detectFirewall() string {
	first := fwBackendNone
	for _, b := range []struct{ name, bin string }{
		{fwBackendUFW, "ufw"}, {fwBackendFirewalld, "firewall-cmd"},
		{fwBackendIptables, "iptables"}, {fwBackendNFT, "nft"},
	} {
		if _, err := exec.LookPath(b.bin); err != nil {
			continue
		}
		if first == fwBackendNone {
			first = b.name
		}
		if firewallActive(b.name) {
			return b.name
		}
	}
	return first
}

func firewallActive(backend string) bool {
	switch backend {
	case fwBackendUFW:
		out, err := runCmd(15*time.Second, "ufw", "status")
		return err == nil && ufwActive(out)
	case fwBackendFirewalld:
		out, err := runCmd(15*time.Second, "firewall-cmd", "--state")
		return err == nil && strings.TrimSpace(out) == "running"
	case fwBackendIptables:
		// Rules for IPv6 alone make it the firewall too.
		return slices.ContainsFunc([]string{"iptables", "ip6tables"}, func(bin string) bool {
			out, err := runCmd(15*time.Second, bin, "-S", "INPUT")
			return err == nil && iptablesFilters(out)
		})
	case fwBackendNFT:
		chains, err := nftInput()
		return err == nil && nftFilters(chains)
	}
	return false
}

func ufwActive(status string) bool {
	line, _, _ := strings.Cut(strings.ToLower(status), "\n")
	return strings.TrimSpace(line) == "status: active"
}

// iptablesFilters reports whether INPUT decides anything itself. Jumps to
// chains other programs keep there (Tailscale, Fail2Ban, Docker) do not count.
func iptablesFilters(out string) bool {
	rules, policy := parseIptablesRules(out)
	if policy == "deny" {
		return true
	}
	for _, r := range rules {
		if r.Action == "allow" || r.Action == "deny" {
			return true
		}
	}
	return false
}

// --- spec validation ---------------------------------------------------------

func parseFWPort(port string) (lo, hi int, multi []int, err error) {
	port = strings.TrimSpace(port)
	if port == "" {
		return 0, 0, nil, fmt.Errorf("port is empty")
	}
	if strings.Contains(port, ",") {
		// Display-only shape (ufw prints "80,443/tcp"); specs take one range.
		return 0, 0, nil, fmt.Errorf("one port or range at a time, got %q", port)
	}
	sep := ""
	if strings.Contains(port, ":") {
		sep = ":"
	} else if strings.Contains(port, "-") {
		sep = "-"
	}
	one := func(s string) (int, error) {
		n, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil || n < 1 || n > 65535 {
			return 0, fmt.Errorf("bad port %q", s)
		}
		return n, nil
	}
	if sep == "" {
		n, err := one(port)
		return n, n, nil, err
	}
	parts := strings.SplitN(port, sep, 2)
	lo, err = one(parts[0])
	if err != nil {
		return 0, 0, nil, err
	}
	hi, err = one(parts[1])
	if err != nil {
		return 0, 0, nil, err
	}
	if lo >= hi {
		return 0, 0, nil, fmt.Errorf("bad range %q", port)
	}
	return lo, hi, nil, nil
}

// fwPortCovers reports whether a rule/display port expression covers p. It
// accepts backend display shapes too (comma lists, dash or colon ranges).
func fwPortCovers(expr string, p int) bool {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return true // unscoped rule covers everything
	}
	for _, part := range strings.Split(expr, ",") {
		part = strings.TrimSpace(part)
		sep := ""
		if strings.Contains(part, ":") {
			sep = ":"
		} else if strings.Contains(part, "-") {
			sep = "-"
		}
		if sep == "" {
			if n, err := strconv.Atoi(part); err == nil && n == p {
				return true
			}
			continue
		}
		b := strings.SplitN(part, sep, 2)
		lo, err1 := strconv.Atoi(strings.TrimSpace(b[0]))
		hi, err2 := strconv.Atoi(strings.TrimSpace(b[1]))
		if err1 == nil && err2 == nil && p >= lo && p <= hi {
			return true
		}
	}
	return false
}

func sanitizeFWComment(s string) string {
	s = strings.Map(func(r rune) rune {
		// ufw refuses a comment with an apostrophe, halfway through a block.
		if r == '\n' || r == '\r' || r == '\'' {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}

// unmapSource writes an IPv4 address given as IPv6 (::ffff:…) as IPv4, so the
// guard and the firewall see the same address.
func unmapSource(s string) (string, error) {
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		return a.Unmap().String(), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || (p.Addr().Is4In6() && p.Bits() < 96) {
		return "", fmt.Errorf("bad source %q: not an IP or CIDR", s)
	}
	if p.Addr().Is4In6() {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.String(), nil
}

func validateFWSpec(spec shared.FirewallRuleSpec) (shared.FirewallRuleSpec, error) {
	spec.Action = strings.ToLower(strings.TrimSpace(spec.Action))
	spec.Proto = strings.ToLower(strings.TrimSpace(spec.Proto))
	spec.Port = strings.TrimSpace(spec.Port)
	spec.Source = strings.TrimSpace(spec.Source)
	spec.Comment = sanitizeFWComment(spec.Comment)
	if spec.Action != "allow" && spec.Action != "deny" {
		return spec, fmt.Errorf("action must be allow or deny")
	}
	if spec.Proto != "tcp" && spec.Proto != "udp" {
		return spec, fmt.Errorf("proto must be tcp or udp")
	}
	if spec.Source != "" {
		source, err := unmapSource(spec.Source)
		if err != nil {
			return spec, err
		}
		spec.Source = source
		if spec.IPv6 && !strings.Contains(source, ":") {
			return spec, fmt.Errorf("%s is an IPv4 address, so it does not fit an IPv6 rule", source)
		}
	}
	if spec.Port == "" {
		// A port-less rule is a whole-IP verdict — meaningful only as a
		// scoped deny. Anything else is a firewall off-switch by typo.
		if spec.Action != "deny" || spec.Source == "" {
			return spec, fmt.Errorf("port is required (a rule with neither port nor source is allow/deny-all)")
		}
		return spec, nil
	}
	if _, _, _, err := parseFWPort(spec.Port); err != nil {
		return spec, err
	}
	return spec, nil
}

// --- SSH guard ----------------------------------------------------------------

func sshdPorts() []int {
	set := map[int]bool{22: true}
	files := []string{"/etc/ssh/sshd_config"}
	// Includes first, so the main file's values are seen too — everything
	// collected is protected, order does not matter for a guard.
	if raw, err := os.ReadFile("/etc/ssh/sshd_config"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if i := strings.Index(line, "#"); i >= 0 {
				line = strings.TrimSpace(line[:i])
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 && strings.EqualFold(fields[0], "Include") {
				for _, pat := range fields[1:] {
					if !filepath.IsAbs(pat) {
						pat = "/etc/ssh/" + pat
					}
					matches, _ := filepath.Glob(pat)
					files = append(files, matches...)
				}
			}
		}
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, p := range parseSSHConfigPorts(string(raw)) {
			set[p] = true
		}
	}
	// What is being listened on counts too, however it was set up.
	if raw, err := exec.Command("ss", "-tlnpH").Output(); err == nil {
		for _, p := range parseSSHListeners(string(raw)) {
			set[p] = true
		}
	}
	// With socket activation systemd holds the port, under its own name.
	for _, unit := range []string{"ssh.socket", "sshd.socket"} {
		if out, err := runCmd(5*time.Second, "systemctl", "show", "-p", "Listen", "--value", unit); err == nil {
			for _, line := range strings.Split(out, "\n") {
				if f := strings.Fields(line); len(f) == 2 && f[1] == "(Stream)" {
					if _, p := splitListenAddr(f[0]); p > 0 {
						set[p] = true
					}
				}
			}
		}
	}
	var out []int
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

// parseSSHConfigPorts reads "Port N" and "ListenAddress host:N" lines.
func parseSSHConfigPorts(config string) []int {
	var out []int
	for _, line := range strings.Split(config, "\n") {
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(strings.NewReplacer("=", " ", `"`, "").Replace(line))
		if len(fields) < 2 {
			continue
		}
		values := fields[1:]
		if strings.EqualFold(fields[0], "ListenAddress") {
			_, port, err := net.SplitHostPort(fields[1])
			if err != nil {
				continue
			}
			values = []string{port}
		} else if !strings.EqualFold(fields[0], "Port") {
			continue
		}
		for _, v := range values {
			if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= 65535 {
				out = append(out, n)
			}
		}
	}
	return out
}

// parseSSHListeners reads `ss -tlnpH`. Loopback ones are X11 and forwards.
func parseSSHListeners(out string) []int {
	var ports []int
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 6 || !strings.Contains(line, `"sshd`) {
			continue
		}
		addr, port := splitListenAddr(f[3])
		if ip, err := netip.ParseAddr(addr); port > 0 && (err != nil || !ip.IsLoopback()) {
			ports = append(ports, port)
		}
	}
	return ports
}

// sshdSessionPorts finds the local ports of live sshd connections — the
// sessions an admin is actually sitting in right now.
func sshdSessionPorts() []int {
	raw, err := exec.Command("ss", "-tnp", "state", "established").Output()
	if err != nil {
		return nil
	}
	return parseSSHSessionPorts(string(raw))
}

func parseSSHSessionPorts(out string) []int {
	set := map[int]bool{}
	for _, line := range strings.Split(out, "\n") {
		// OpenSSH 9.8 and later call the process of a session sshd-session.
		if !strings.Contains(line, `"sshd`) {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		// With a state filter ss leaves the state column out: ours, then theirs.
		_, port := splitListenAddr(fields[2])
		if port > 0 {
			set[port] = true
		}
	}
	var ports []int
	for p := range set {
		ports = append(ports, p)
	}
	return ports
}

func (c *linuxCollector) protectedPorts() []int {
	set := map[int]bool{}
	for _, p := range sshdPorts() {
		set[p] = true
	}
	for _, p := range sshdSessionPorts() {
		set[p] = true
	}
	// WireGuard's UDP port is the only inbound the agent needs. Denying it
	// from the panel would lock the box out the same way a closed SSH port
	// would. Tailscale agents still guard the old listen port in case a
	// leftover INPUT rule is the only thing keeping a direct probe working.
	if c.cfg != nil && c.cfg.IsWireGuard() && c.cfg.WG != nil && c.cfg.WG.ListenPort > 0 {
		set[c.cfg.WG.ListenPort] = true
	} else if c.cfg != nil && c.cfg.ListenPort > 0 {
		set[c.cfg.ListenPort] = true
	} else {
		set[shared.WGDefaultPort] = true
	}
	var out []int
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

func guardDeny(spec shared.FirewallRuleSpec, protected []int) (string, error) {
	port := 0
	for _, p := range protected {
		if spec.Port != "" && fwPortCovers(spec.Port, p) {
			port = p
			break
		}
	}
	if spec.Port != "" && port == 0 {
		return "", nil
	}
	if spec.Source == "" {
		return "", fmt.Errorf("refusing to deny protected port %d to the whole world (ssh/agent guard)", port)
	}
	// Blocks go in front of the allows, so one that holds the administrator's
	// own address would lock them out. 0.0.0.0/0 holds it too.
	if err := guardAddress(spec.Source); err != nil {
		return "", err
	}
	if spec.Port == "" {
		return fmt.Sprintf("blocks ALL ports including SSH for %s", spec.Source), nil
	}
	return fmt.Sprintf("touches protected port %d (ssh/agent) for %s", port, spec.Source), nil
}

// --- status ---------------------------------------------------------------------

func (c *linuxCollector) FirewallStatus() (shared.FirewallStatus, error) {
	st := shared.FirewallStatus{Backend: detectFirewall(), Cloud: detectCloud("/sys")}
	st.ProtectedPorts = c.protectedPorts()
	if ports, err := c.Ports(); err == nil {
		st.OpenPorts = ports
	}
	switch st.Backend {
	case fwBackendUFW:
		return st, ufwStatus(&st)
	case fwBackendFirewalld:
		return st, firewalldStatus(&st)
	case fwBackendIptables:
		return st, iptablesStatus(&st)
	case fwBackendNFT:
		return st, nftStatus(&st)
	default:
		st.Note = "no supported firewall found (looked for ufw, firewalld, iptables, nft)"
		return st, nil
	}
}

// detectCloud names the clouds that keep ports closed in their own panel, by
// what the virtual machine's firmware says. It asks nothing over the network.
func detectCloud(sys string) string {
	read := func(p string) string {
		b, _ := os.ReadFile(filepath.Join(sys, p))
		return strings.ToLower(strings.TrimSpace(string(b)))
	}
	dmi := func(f string) string { return read("class/dmi/id/" + f) }
	switch {
	case dmi("chassis_asset_tag") == "oraclecloud.com":
		return "oracle"
	case dmi("product_name") == "google compute engine":
		return "google"
	case dmi("sys_vendor") == "amazon ec2", strings.HasPrefix(dmi("board_asset_tag"), "i-"), // Nitro
		strings.HasSuffix(dmi("bios_version"), "amazon"), strings.HasPrefix(read("hypervisor/uuid"), "ec2"): // Xen
		return "aws"
	}
	return ""
}

func markProtectedRules(st *shared.FirewallStatus) {
	for _, rules := range [][]shared.FirewallRule{st.Rules, st.Rules6} {
		markProtected(rules, st.ProtectedPorts)
	}
}

func markProtected(rules []shared.FirewallRule, protected []int) {
	for i := range rules {
		r := &rules[i]
		if r.ID == "" || r.Action != "allow" {
			continue
		}
		// Proto is ignored on purpose: a tcp allow on 22 guards the ssh
		// port even if some backend reports the rule as "any".
		for _, p := range protected {
			if fwPortCovers(r.Port, p) {
				r.Protected = true
				break
			}
		}
	}
}

// --- ufw --------------------------------------------------------------------------

var ufwNumRe = regexp.MustCompile(`^\[\s*(\d+)\]`)

func ufwStatus(st *shared.FirewallStatus) error {
	st.Editable = true
	out, err := runCmd(15*time.Second, "ufw", "status", "numbered")
	if err != nil {
		return fmt.Errorf("ufw status: %v", err)
	}
	lines := strings.Split(out, "\n")
	if len(lines) > 0 && strings.Contains(strings.ToLower(lines[0]), "status: active") {
		st.Enabled = true
	}
	if v, err := runCmd(15*time.Second, "ufw", "status", "verbose"); err == nil {
		for _, l := range strings.Split(strings.ToLower(v), "\n") {
			if strings.Contains(l, "default:") {
				if strings.Contains(l, "deny (incoming)") {
					st.DefaultIncoming = "deny"
				} else if strings.Contains(l, "allow (incoming)") {
					st.DefaultIncoming = "allow"
				}
				break
			}
		}
	}
	cols := regexp.MustCompile(`\s{2,}`)
	for _, l := range lines {
		m := ufwNumRe.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		rest := strings.TrimSpace(l[len(m[0]):])
		parts := cols.Split(rest, 3)
		if len(parts) < 3 {
			parts = strings.Fields(rest)
			if len(parts) < 3 {
				continue
			}
			parts = []string{parts[0], strings.Join(parts[1:len(parts)-1], " "), parts[len(parts)-1]}
		}
		to, action, from := strings.TrimSpace(parts[0]), strings.ToUpper(strings.TrimSpace(parts[1])), strings.TrimSpace(parts[2])
		rule := shared.FirewallRule{ID: m[1], Raw: strings.TrimSpace(l)}
		switch {
		case strings.HasPrefix(action, "ALLOW"), strings.HasPrefix(action, "LIMIT"):
			rule.Action = "allow"
		case strings.HasPrefix(action, "DENY"), strings.HasPrefix(action, "REJECT"):
			rule.Action = "deny"
		default:
			rule.Action = "other"
		}
		to = strings.TrimSpace(strings.TrimSuffix(to, "(v6)"))
		if dst, dev, ok := strings.Cut(to, " on "); ok {
			to, rule.Interface = strings.TrimSpace(dst), strings.TrimSpace(dev)
		}
		// "192.0.2.1 22/tcp" opens a port on that address of the server only.
		to, _ = ufwDest(to)
		if to != "" && !strings.EqualFold(to, "Anywhere") {
			// "22/tcp", "80,443/tcp", "8000:8010/udp" or bare "22".
			rule.Proto = "any"
			pp := to
			if i := strings.LastIndex(pp, "/"); i >= 0 {
				rule.Proto = strings.ToLower(pp[i+1:])
				pp = pp[:i]
			}
			rule.Port = pp
			if !plainPortRe.MatchString(pp) {
				// An application profile ("OpenSSH"). Its ports are what the
				// SSH guard has to see.
				if ports, proto := ufwAppPorts(pp); ports != "" {
					rule.Port, rule.Proto, rule.Comment = ports, proto, pp
				}
			}
		} else {
			rule.Proto = "any"
		}
		if !strings.HasPrefix(strings.ToLower(from), "anywhere") {
			rule.Source = strings.Fields(from)[0]
		}
		st.Rules = append(st.Rules, rule)
	}
	markProtectedRules(st)
	return nil
}

// ufwDest splits the server's own address off the "To" column of a rule.
func ufwDest(to string) (rest string, ok bool) {
	first, rest, _ := strings.Cut(to, " ")
	if _, err := netip.ParsePrefix(first); err != nil {
		if _, err := netip.ParseAddr(first); err != nil {
			return to, false
		}
	}
	return strings.TrimSpace(rest), true
}

// ufwAppPorts resolves an application profile. Proto is "any" when the
// profile mixes tcp and udp.
func ufwAppPorts(app string) (ports, proto string) {
	out, err := runCmd(10*time.Second, "ufw", "app", "info", app)
	if err != nil {
		return "", ""
	}
	return parseUfwApp(out)
}

func parseUfwApp(out string) (ports, proto string) {
	_, list, ok := strings.Cut(out, "\nPort")
	if !ok {
		return "", ""
	}
	_, list, _ = strings.Cut(list, ":")
	var all []string
	for _, f := range strings.Fields(list) {
		p, pr, scoped := strings.Cut(f, "/")
		if !plainPortRe.MatchString(p) {
			return "", ""
		}
		if !scoped {
			pr = "any"
		}
		if proto != "" && proto != pr {
			pr = "any"
		}
		proto = pr
		all = append(all, p)
	}
	return strings.Join(all, ","), proto
}

// ufwArgs are the ufw calls a rule takes. The first matching rule wins, so a
// block goes to the top. ufw will not move a rule that is already there, and
// skips the new one when an allow for the same traffic exists: a plain "deny"
// turns either into a block in place, which is then taken out.
func ufwArgs(spec shared.FirewallRuleSpec, allow bool) [][]string {
	port := strings.ReplaceAll(spec.Port, "-", ":")
	var rule []string
	switch {
	case spec.Port == "":
		rule = []string{"from", spec.Source}
	case spec.Source == "":
		rule = []string{port + "/" + spec.Proto}
	default:
		rule = []string{"from", spec.Source, "to", "any", "port", port, "proto", spec.Proto}
	}
	add := rule
	if spec.Comment != "" {
		add = append(slices.Clone(rule), "comment", spec.Comment)
	}
	if allow {
		return [][]string{append([]string{"allow"}, add...)}
	}
	return [][]string{
		append([]string{"deny"}, rule...),
		append([]string{"delete", "deny"}, rule...),
		append([]string{"prepend", "deny"}, add...),
	}
}

func ufwCommands(spec shared.FirewallRuleSpec, allow bool) []string {
	var out []string
	for _, args := range ufwArgs(spec, allow) {
		out = append(out, shellJoin(append([]string{"ufw"}, args...)))
	}
	return out
}

func ufwRun(spec shared.FirewallRuleSpec, allow bool) error {
	all := ufwArgs(spec, allow)
	for i, args := range all {
		if out, err := runCmd(30*time.Second, "ufw", args...); err != nil {
			if !allow && i == len(all)-1 {
				// Put a block back where the allow was, rather than leave neither.
				_, _ = runCmd(30*time.Second, "ufw", all[0]...)
			}
			return fmt.Errorf("ufw %s: %s", args[0], firstLine(out))
		}
	}
	return nil
}

func ufwDelete(id string) error {
	if _, err := strconv.Atoi(id); err != nil {
		return fmt.Errorf("bad ufw rule number %q", id)
	}
	out, err := runCmd(30*time.Second, "ufw", "--force", "delete", id)
	if err != nil {
		return fmt.Errorf("ufw delete: %s", firstLine(out))
	}
	return nil
}

// --- firewalld --------------------------------------------------------------------

func firewalldZone() string {
	out, err := runCmd(10*time.Second, "firewall-cmd", "--get-default-zone")
	if err != nil {
		return "public"
	}
	if z := strings.TrimSpace(out); z != "" {
		return z
	}
	return "public"
}

func parseFwRichRule(raw string) shared.FirewallRule {
	r := shared.FirewallRule{Proto: "any", Raw: raw}
	srcRe := regexp.MustCompile(`source address="([^"]+)"`)
	portRe := regexp.MustCompile(`port port="([^"]+)" protocol="([^"]+)"`)
	svcRe := regexp.MustCompile(`service name="([^"]+)"`)
	if m := srcRe.FindStringSubmatch(raw); m != nil {
		r.Source = m[1]
	}
	if m := portRe.FindStringSubmatch(raw); m != nil {
		r.Port = strings.ReplaceAll(m[1], "-", ":")
		r.Proto = strings.ToLower(m[2])
	} else if m := svcRe.FindStringSubmatch(raw); m != nil {
		r.Comment = "service " + m[1]
	}
	low := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.HasSuffix(low, "accept"):
		r.Action = "allow"
	case strings.HasSuffix(low, "reject"), strings.HasSuffix(low, "drop"):
		r.Action = "deny"
	default:
		r.Action = "other"
	}
	return r
}

func firewalldStatus(st *shared.FirewallStatus) error {
	st.Editable = true
	zone := firewalldZone()
	st.BackendDetail = "zone " + zone
	if out, err := runCmd(10*time.Second, "firewall-cmd", "--state"); err == nil {
		st.Enabled = strings.TrimSpace(out) == "running"
	}
	// firewalld defaults to deny-incoming on public; the target is explicit.
	if out, err := runCmd(10*time.Second, "firewall-cmd", "--zone="+zone, "--get-target"); err == nil {
		switch strings.ToLower(strings.TrimSpace(out)) {
		case "accept":
			st.DefaultIncoming = "allow"
		case "drop", "%%reject%%", "reject":
			st.DefaultIncoming = "deny"
		}
	}
	if out, err := runCmd(15*time.Second, "firewall-cmd", "--zone="+zone, "--list-services"); err == nil {
		for _, s := range strings.Fields(out) {
			r := shared.FirewallRule{Action: "allow", Proto: "any", Port: s, Comment: "service " + s, Raw: "service: " + s}
			if info, err := runCmd(10*time.Second, "firewall-cmd", "--info-service="+s); err == nil {
				r.Port, r.Proto = parseFwService(info, s)
			}
			st.Rules = append(st.Rules, r)
		}
	}
	if out, err := runCmd(15*time.Second, "firewall-cmd", "--zone="+zone, "--list-ports"); err == nil {
		for _, p := range strings.Fields(out) {
			proto := "tcp"
			port := p
			if i := strings.LastIndex(p, "/"); i >= 0 {
				port, proto = p[:i], strings.ToLower(p[i+1:])
			}
			st.Rules = append(st.Rules, shared.FirewallRule{
				ID: "port:" + p, Action: "allow", Proto: proto,
				Port: strings.ReplaceAll(port, "-", ":"), Raw: p,
			})
		}
	}
	if out, err := runCmd(15*time.Second, "firewall-cmd", "--zone="+zone, "--list-rich-rules"); err == nil {
		idx := 0
		for _, l := range strings.Split(out, "\n") {
			l = strings.TrimSpace(l)
			if l == "" {
				continue
			}
			r := parseFwRichRule(l)
			r.ID = "rich:" + strconv.Itoa(idx)
			idx++
			st.Rules = append(st.Rules, r)
		}
	}
	markProtectedRules(st)
	return nil
}

// parseFwService reads the ports out of `firewall-cmd --info-service`. One
// without ports (a protocol or a helper) keeps its name, which matches none.
func parseFwService(info, name string) (ports, proto string) {
	for _, l := range strings.Split(info, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "ports:"); ok {
			var all []string
			for _, f := range strings.Fields(v) {
				p, pr, _ := strings.Cut(f, "/")
				if proto != "" && proto != pr {
					pr = "any"
				}
				proto = pr
				all = append(all, p)
			}
			if len(all) > 0 {
				return strings.Join(all, ","), proto
			}
		}
	}
	return name, "any"
}

func fwRichRule(spec shared.FirewallRuleSpec, allow bool) string {
	verdict := "drop"
	if allow {
		verdict = "accept"
	}
	family := "ipv4"
	if strings.Contains(spec.Source, ":") {
		family = "ipv6"
	}
	var b strings.Builder
	fmt.Fprintf(&b, `rule family="%s"`, family)
	if spec.Source != "" {
		fmt.Fprintf(&b, ` source address="%s"`, spec.Source)
	}
	if spec.Port != "" {
		lo, hi, _, _ := parseFWPort(spec.Port)
		port := strconv.Itoa(lo)
		if hi != lo {
			port = fmt.Sprintf("%d-%d", lo, hi)
		}
		fmt.Fprintf(&b, ` port port="%s" protocol="%s"`, port, spec.Proto)
	}
	fmt.Fprintf(&b, ` %s`, verdict)
	return b.String()
}

func firewalldRun(spec shared.FirewallRuleSpec, allow bool) error {
	zone := firewalldZone()
	var args []string
	if spec.Port != "" && spec.Source == "" {
		lo, hi, _, _ := parseFWPort(spec.Port)
		port := strconv.Itoa(lo)
		if hi != lo {
			port = fmt.Sprintf("%d-%d", lo, hi)
		}
		if allow {
			args = []string{"--permanent", "--zone=" + zone, "--add-port=" + port + "/" + spec.Proto}
		} else {
			// firewalld has no bare deny-port: a rich drop rule does it.
			args = []string{"--permanent", "--zone=" + zone, "--add-rich-rule=" + fwRichRule(spec, false)}
		}
	} else {
		args = []string{"--permanent", "--zone=" + zone, "--add-rich-rule=" + fwRichRule(spec, allow)}
	}
	if out, err := runCmd(30*time.Second, "firewall-cmd", args...); err != nil {
		return fmt.Errorf("firewall-cmd: %s", firstLine(out))
	}
	if out, err := runCmd(30*time.Second, "firewall-cmd", "--reload"); err != nil {
		return fmt.Errorf("firewall-cmd reload: %s", firstLine(out))
	}
	return nil
}

func firewalldDelete(zone, id string) (string, error) {
	if strings.HasPrefix(id, "port:") {
		return fmt.Sprintf("--remove-port=%s", strings.TrimPrefix(id, "port:")), nil
	}
	if strings.HasPrefix(id, "rich:") {
		n, err := strconv.Atoi(strings.TrimPrefix(id, "rich:"))
		if err != nil || n < 0 {
			return "", fmt.Errorf("bad rule id %q", id)
		}
		out, err := runCmd(15*time.Second, "firewall-cmd", "--zone="+zone, "--list-rich-rules")
		if err != nil {
			return "", err
		}
		var rules []string
		for _, l := range strings.Split(out, "\n") {
			if l = strings.TrimSpace(l); l != "" {
				rules = append(rules, l)
			}
		}
		if n >= len(rules) {
			return "", fmt.Errorf("rule %q no longer exists — reload and retry", id)
		}
		return "--remove-rich-rule=" + rules[n], nil
	}
	return "", fmt.Errorf("rule %q cannot be deleted here", id)
}

// --- iptables ------------------------------------------------------------------------

func iptablesStatus(st *shared.FirewallStatus) error {
	st.Editable = true
	if out, err := runCmd(3*time.Second, "iptables", "--version"); err == nil && strings.Contains(out, "nf_tables") {
		st.BackendDetail = "iptables over nf_tables"
	}
	// -S takes no --line-numbers (that is -L's flag; asking for it made
	// iptables exit 2 and the whole tab fail). Rule numbers are positions.
	out, err := runCmd(15*time.Second, "iptables", "-S", "INPUT")
	if err != nil {
		return fmt.Errorf("iptables: %v", err)
	}
	st.Enabled = true // no daemon to be down; the chain is the firewall
	st.Rules, st.DefaultIncoming = parseIptablesRules(out)
	if six := ip6Status(); six.Enabled {
		st.HasIPv6, st.Rules6, st.DefaultIncoming6 = true, six.Rules, six.DefaultIncoming
		for i := range st.Rules6 {
			st.Rules6[i].ID = "6:" + st.Rules6[i].ID
		}
	} else {
		st.Note = "IPv4 only."
	}
	if _, err := exec.LookPath("netfilter-persistent"); err != nil {
		if _, err := exec.LookPath("iptables-save"); err == nil {
			st.Note = strings.TrimSpace(st.Note + " Rules do not survive reboot — install iptables-persistent (netfilter-persistent save).")
		}
	}
	markProtectedRules(st)
	return nil
}

// parseIptablesRules reads `iptables -S INPUT`. Each rule's ID is its
// 1-based position in the chain, which is what `iptables -D INPUT N` takes.
func parseIptablesRules(out string) (rules []shared.FirewallRule, defaultIncoming string) {
	n := 0
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "-P INPUT") {
			switch {
			case strings.Contains(l, "DROP"), strings.Contains(l, "REJECT"):
				defaultIncoming = "deny"
			case strings.Contains(l, "ACCEPT"):
				defaultIncoming = "allow"
			}
			continue
		}
		if !strings.HasPrefix(l, "-A INPUT ") {
			continue
		}
		n++
		rules = append(rules, parseIptablesLine(l, n))
	}
	return rules, defaultIncoming
}

func parseIptablesLine(line string, id int) shared.FirewallRule {
	r := shared.FirewallRule{ID: strconv.Itoa(id), Proto: "any", Raw: line}
	// A comment's text is not part of the rule.
	if m := iptCommentRe.FindStringSubmatch(line); m != nil {
		r.Comment = strings.Trim(m[1], `"'`)
	}
	fields := strings.Fields(iptCommentRe.ReplaceAllString(line, ""))
	for i := 2; i < len(fields); i++ {
		// "! -p udp" says what the rule is not about. It is left unread.
		negated := fields[i-1] == "!"
		switch fields[i] {
		case "-p":
			if i+1 < len(fields) && !negated {
				r.Proto = strings.ToLower(fields[i+1])
				i++
			}
		case "-s":
			if i+1 < len(fields) && !negated {
				r.Source = fields[i+1]
				i++
			}
		case "-i":
			// "! -i lo" is every interface but that one, not that one.
			if i+1 < len(fields) && !negated {
				r.Interface = fields[i+1]
				i++
			}
		case "--dport", "--dports":
			if i+1 < len(fields) && !negated {
				r.Port = fields[i+1]
				i++
			}
		case "-j":
			if i+1 < len(fields) {
				switch strings.ToUpper(fields[i+1]) {
				case "ACCEPT":
					r.Action = "allow"
				case "DROP", "REJECT":
					r.Action = "deny"
				default:
					r.Action = "other"
				}
				i++
			}
		}
	}
	if r.Action == "" {
		r.Action = "other"
	}
	return r
}

// iptablesOwnRe: rules that keep this server's own traffic, connections that
// are already open and Tailscale working. A block goes behind them.
var iptablesOwnRe = regexp.MustCompile(`^-A INPUT( -i lo| -j ts-input| -m (state|conntrack) --(ct)?state (RELATED,ESTABLISHED|ESTABLISHED,RELATED))( -m comment --comment ("[^"]*"|\S+))?( -j ACCEPT)?$`)

// iptablesDenyAt is the position for a block: in front of every rule that
// could let the same traffic in, as the first matching rule wins.
func iptablesDenyAt(rules []shared.FirewallRule) int {
	at := 0
	for at < len(rules) && iptablesOwnRe.MatchString(rules[at].Raw) {
		at++
	}
	return at + 1
}

// iptablesAllowAt is where an allow has to go to do anything: in front of the
// first block of everyone that could catch the same traffic. 0 appends.
func iptablesAllowAt(rules []shared.FirewallRule, spec shared.FirewallRuleSpec) int {
	lo, hi, _, _ := parseFWPort(spec.Port)
	for i, r := range rules {
		if r.Action == "deny" && r.Source == "" && (r.Proto == "any" || r.Proto == "all" || r.Proto == spec.Proto) &&
			(fwPortCovers(r.Port, lo) || fwPortCovers(r.Port, hi)) {
			return i + 1
		}
	}
	return 0
}

// coversLoopback: a block for these sources would also catch this server
// talking to itself.
func coversLoopback(source string) bool {
	if source == "" {
		return true
	}
	p, err := netip.ParsePrefix(source)
	return err == nil && (p.Contains(netip.AddrFrom4([4]byte{127, 0, 0, 1})) || p.Contains(netip.IPv6Loopback()))
}

// iptablesArgs inserts a rule at position at, or appends it when that is 0. A
// block stops new connections only: the answers to the server's own requests
// come in through the same chain.
func iptablesArgs(spec shared.FirewallRuleSpec, allow bool, at int) []string {
	target := "ACCEPT"
	args := []string{"-A", "INPUT"}
	if at > 0 {
		args = []string{"-I", "INPUT", strconv.Itoa(at)}
	}
	if !allow {
		target = "DROP"
		if coversLoopback(spec.Source) {
			// A proxy on this server still has to reach the port.
			args = append(args, "!", "-i", "lo")
		}
	}
	if spec.Source != "" {
		args = append(args, "-s", spec.Source)
	}
	if spec.Port != "" {
		args = append(args, "-p", spec.Proto, "-m", spec.Proto, "--dport",
			strings.ReplaceAll(spec.Port, "-", ":"))
	}
	if !allow {
		args = append(args, "-m", "conntrack", "--ctstate", "NEW")
	}
	comment := spec.Comment
	if comment == "" {
		comment = "beacle"
	}
	return append(args, "-j", target, "-m", "comment", "--comment", comment)
}

// iptablesBin picks the program for a rule: IPv6 has a chain of its own.
func iptablesBin(ipv6 bool) string {
	if ipv6 {
		return "ip6tables"
	}
	return "iptables"
}

// iptablesCommand reads the chain first, for where the rule has to go.
func iptablesCommand(spec shared.FirewallRuleSpec, allow bool) ([]string, error) {
	bin := iptablesBin(spec.IPv6 || strings.Contains(spec.Source, ":"))
	out, err := runCmd(15*time.Second, bin, "-S", "INPUT")
	if err != nil {
		return nil, fmt.Errorf("%s: %v", bin, err)
	}
	rules, _ := parseIptablesRules(out)
	at := iptablesDenyAt(rules)
	if allow {
		at = iptablesAllowAt(rules, spec)
	}
	return append([]string{bin}, iptablesArgs(spec, allow, at)...), nil
}

func iptablesPersist() {
	if _, err := exec.LookPath("netfilter-persistent"); err != nil {
		return
	}
	_, _ = runCmd(15*time.Second, "netfilter-persistent", "save")
}

func iptablesRun(spec shared.FirewallRuleSpec, allow bool) error {
	cmd, err := iptablesCommand(spec, allow)
	if err != nil {
		return err
	}
	bin, args := cmd[0], cmd[1:]
	if !allow && args[0] == "-I" {
		// The same block further down is moved, not doubled.
		_, _ = runCmd(30*time.Second, bin, append([]string{"-D", "INPUT"}, args[3:]...)...)
	}
	out, err := runCmd(30*time.Second, bin, args...)
	if err != nil {
		return fmt.Errorf("%s: %s", bin, firstLine(out))
	}
	iptablesPersist()
	return nil
}

// iptablesDeleteArgs is the command for a rule id: a position, after "6:" for
// ip6tables.
func iptablesDeleteArgs(id string) ([]string, error) {
	n, ipv6 := strings.CutPrefix(id, "6:")
	if _, err := strconv.Atoi(n); err != nil {
		return nil, fmt.Errorf("bad iptables rule number %q", id)
	}
	return []string{iptablesBin(ipv6), "-D", "INPUT", n}, nil
}

func iptablesDelete(id string) error {
	cmd, err := iptablesDeleteArgs(id)
	if err != nil {
		return err
	}
	out, err := runCmd(30*time.Second, cmd[0], cmd[1:]...)
	if err != nil {
		return fmt.Errorf("%s delete: %s", cmd[0], firstLine(out))
	}
	iptablesPersist()
	return nil
}

// --- nftables (read-only) ------------------------------------------------------------------

// nftChain is one chain that filters incoming traffic. Unlike in iptables
// there can be several, and a packet has to get through all of them.
type nftChain struct {
	family, table, name string
	policy              string // "allow" or "deny"
	rules               []shared.FirewallRule
}

func nftInput() ([]nftChain, error) {
	out, err := runCmd(15*time.Second, "nft", "--json", "list", "ruleset")
	if err != nil {
		return nil, fmt.Errorf("nft: %v", err)
	}
	return parseNft([]byte(out))
}

func parseNft(out []byte) ([]nftChain, error) {
	var doc struct {
		Nftables []struct {
			Chain *struct {
				Family, Table, Name, Hook, Policy string
			}
			Rule *struct {
				Family, Table, Chain string
				Expr                 []map[string]any
			}
		}
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, fmt.Errorf("nft parse: %v", err)
	}
	var chains []nftChain
	for _, o := range doc.Nftables {
		c := o.Chain
		if c == nil || c.Hook != "input" || (c.Family != "ip" && c.Family != "ip6" && c.Family != "inet") {
			continue
		}
		policy := "allow"
		if c.Policy == "drop" {
			policy = "deny"
		}
		chains = append(chains, nftChain{family: c.Family, table: c.Table, name: c.Name, policy: policy})
	}
	for _, o := range doc.Nftables {
		if o.Rule == nil {
			continue
		}
		for i := range chains {
			if c := &chains[i]; c.family == o.Rule.Family && c.table == o.Rule.Table && c.name == o.Rule.Chain {
				c.rules = append(c.rules, parseNftRule(o.Rule.Expr))
			}
		}
	}
	return chains, nil
}

// nftFilters reports whether somebody set nftables up as a firewall. The
// tables Fail2Ban keeps its bans in do not count, nor do jumps to the chains
// of other programs.
func nftFilters(chains []nftChain) bool {
	for _, c := range chains {
		if c.policy == "deny" {
			return true
		}
		if strings.HasPrefix(c.table, "f2b-") {
			continue
		}
		for _, r := range c.rules {
			if r.Action == "allow" || r.Action == "deny" {
				return true
			}
		}
	}
	return false
}

func nftStatus(st *shared.FirewallStatus) error {
	st.Editable = false
	st.Note = "nftables without an iptables wrapper: listing only, rules are managed outside Beacle"
	chains, err := nftInput()
	if err != nil || len(chains) == 0 {
		return err
	}
	st.Enabled = true
	st.DefaultIncoming = "allow"
	var names []string
	for _, c := range chains {
		names = append(names, c.table+" "+c.name)
		if c.policy == "deny" {
			st.DefaultIncoming = "deny"
		}
		st.Rules = append(st.Rules, c.rules...)
	}
	sort.Strings(names)
	st.BackendDetail = "input chains: " + strings.Join(names, ", ")
	markProtectedRules(st)
	return nil
}

// nftUnread marks a rule with a condition this listing does not understand.
const nftUnread = "(more conditions)"

// nftValue writes the right side of a match: a value, a range, a network, a
// named set or a list of these. ok is false for anything else.
func nftValue(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case float64:
		return strconv.Itoa(int(t)), true
	case []any:
		var parts []string
		for _, e := range t {
			s, ok := nftValue(e)
			if !ok {
				return "", false
			}
			parts = append(parts, s)
		}
		return strings.Join(parts, ","), len(parts) > 0
	case map[string]any:
		if set, ok := t["set"]; ok {
			return nftValue(set)
		}
		if r, ok := t["range"].([]any); ok && len(r) == 2 {
			lo, ok1 := nftValue(r[0])
			hi, ok2 := nftValue(r[1])
			return lo + "-" + hi, ok1 && ok2
		}
		if p, ok := t["prefix"].(map[string]any); ok {
			return fmt.Sprintf("%v/%v", p["addr"], p["len"]), true
		}
	}
	return "", false
}

func parseNftRule(expr []map[string]any) shared.FirewallRule {
	r := shared.FirewallRule{Proto: "any", Action: "other"}
	var desc []string
	verdict, unread := false, false
	for _, e := range expr {
		for kind, v := range e {
			switch kind {
			case "accept":
				r.Action, verdict = "allow", true
				desc = append(desc, "accept")
			case "drop", "reject":
				r.Action, verdict = "deny", true
				desc = append(desc, kind)
			case "jump", "goto":
				verdict = true
				t, _ := v.(map[string]any)
				desc = append(desc, fmt.Sprintf("-j %v", t["target"]))
			case "counter", "log", "comment":
			case "match":
				m, _ := v.(map[string]any)
				text, ok := nftMatch(&r, m)
				if !ok {
					unread = true
					continue
				}
				desc = append(desc, text)
			default:
				// vmap, queue, limit and the rest may let something in.
				verdict, unread = true, true
			}
		}
	}
	if !verdict {
		desc = append(desc, nftNoVerdict)
	}
	if unread {
		desc = append(desc, nftUnread)
	}
	r.Raw = strings.Join(desc, " ")
	return r
}

// nftNoVerdict: the rule only counts or logs, and decides nothing.
const nftNoVerdict = "(decides nothing)"

// nftMatch reads one condition into the rule.
func nftMatch(r *shared.FirewallRule, m map[string]any) (string, bool) {
	op, _ := m["op"].(string)
	val, ok := nftValue(m["right"])
	if !ok || (op != "==" && op != "in") {
		return "", false
	}
	left, _ := m["left"].(map[string]any)
	if p, ok := left["payload"].(map[string]any); ok {
		proto, _ := p["protocol"].(string)
		switch field, _ := p["field"].(string); {
		case field == "dport" && proto == "th":
			r.Port = val
			return "dport " + val, true
		case field == "dport":
			r.Port, r.Proto = val, proto
			return proto + " dport " + val, true
		case field == "saddr" && proto != "ether":
			r.Source = val
			return "from " + val, true
		case field == "protocol" && !strings.Contains(val, ","):
			r.Proto = val
			return "proto " + val, true
		case proto == "icmp" || proto == "icmpv6":
			r.Proto = proto
			return proto + " " + field + " " + val, true
		}
		return "", false
	}
	if t, ok := left["meta"].(map[string]any); ok {
		switch key, _ := t["key"].(string); {
		case key == "iifname" || key == "iif":
			r.Interface = val
			return "on " + val, true
		case key == "l4proto" && !strings.Contains(val, ","):
			r.Proto = val
			return "proto " + val, true
		}
		return "", false
	}
	if t, ok := left["ct"].(map[string]any); ok && t["key"] == "state" {
		return "--state " + strings.ToUpper(val), true
	}
	return "", false
}

// --- mutations ------------------------------------------------------------------------

func shellJoin(argv []string) string {
	var b strings.Builder
	for i, a := range argv {
		if i > 0 {
			b.WriteString(" ")
		}
		if strings.ContainsAny(a, " \t\"'") {
			b.WriteString("'")
			b.WriteString(strings.ReplaceAll(a, "'", `'\''`))
			b.WriteString("'")
		} else {
			b.WriteString(a)
		}
	}
	return b.String()
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "\n"); i >= 0 {
		s = s[:i]
	}
	if s == "" {
		return "failed"
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// oneFamily refuses an IPv6-only rule where rules count for both: it would
// open or close IPv4 as well.
func oneFamily(backend string, spec shared.FirewallRuleSpec) error {
	if spec.IPv6 && backend != fwBackendIptables {
		return fmt.Errorf("%s rules count for IPv4 and IPv6 alike; only iptables has separate IPv6 rules", backend)
	}
	return nil
}

func joinNotes(first string, more []string) string {
	if first != "" {
		more = append([]string{first}, more...)
	}
	return strings.Join(more, "; ")
}

// denyNotes says when a block would be accepted and still close nothing.
func (c *linuxCollector) denyNotes(backend string, spec shared.FirewallRuleSpec) []string {
	var notes []string
	if (backend == fwBackendUFW || backend == fwBackendFirewalld) && !firewallActive(backend) {
		notes = append(notes, "the firewall is switched off, so this block does nothing until it is turned on")
	}
	if spec.Port == "" || spec.Source != "" || spec.IPv6 {
		return notes
	}
	lo, _, _, _ := parseFWPort(spec.Port)
	switch backend {
	case fwBackendUFW:
		for _, r := range append(ufwOutside("iptables", "ufw"), ufwOutside("ip6tables", "ufw6")...) {
			if (r.Proto == "any" || r.Proto == spec.Proto) && fwPortCovers(r.Port, lo) {
				notes = append(notes, "a rule outside ufw lets this in before ufw is asked, so the block may do nothing: "+r.Raw)
				break
			}
		}
	case fwBackendIptables:
		if publicIPv6() {
			six := shared.NetPort{Port: lo, Protocol: spec.Proto, Addresses: []string{"::"}}
			portReach(&six, ip6Status())
			if six.Reach != "nobody" {
				notes = append(notes, "this closes IPv4 only: IPv6 stays open until the same block is added to the IPv6 rules")
			}
		}
	}
	if ports, err := c.Ports(); err == nil && slices.ContainsFunc(ports, func(p shared.PortInfo) bool {
		return p.ProcessName == "docker-proxy" && p.Protocol == spec.Proto && fwPortCovers(spec.Port, p.Port)
	}) {
		notes = append(notes, "Docker publishes this port ahead of the firewall, so this does not close it")
	}
	return notes
}

func (c *linuxCollector) FirewallDryRun(req shared.FirewallDryRunRequest) (shared.FirewallDryRun, error) {
	var out shared.FirewallDryRun
	backend := detectFirewall()
	switch backend {
	case fwBackendNone, fwBackendNFT:
		return out, fmt.Errorf("backend %q is not editable", backend)
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "delete" {
		id := strings.TrimSpace(req.ID)
		if id == "" {
			return out, fmt.Errorf("rule id is required")
		}
		cmd, warning, err := fwDeleteCommand(backend, id, c.protectedPorts())
		if err != nil {
			return out, err
		}
		out.Commands = []string{cmd}
		out.Warning = warning
		return out, nil
	}
	if req.Spec == nil {
		return out, fmt.Errorf("spec is required")
	}
	spec, err := validateFWSpec(*req.Spec)
	if err != nil {
		return out, err
	}
	allow := action == "allow"
	if action != "allow" && action != "deny" {
		return out, fmt.Errorf("action must be allow, deny or delete")
	}
	if err := oneFamily(backend, spec); err != nil {
		return out, err
	}
	if !allow {
		warning, err := guardDeny(spec, c.protectedPorts())
		if err != nil {
			return out, err
		}
		out.Warning = joinNotes(warning, c.denyNotes(backend, spec))
	}
	switch backend {
	case fwBackendUFW:
		out.Commands = ufwCommands(spec, allow)
	case fwBackendFirewalld:
		zone := firewalldZone()
		if spec.Port != "" && spec.Source == "" && allow {
			lo, hi, _, _ := parseFWPort(spec.Port)
			port := strconv.Itoa(lo)
			if hi != lo {
				port = fmt.Sprintf("%d-%d", lo, hi)
			}
			out.Commands = []string{
				shellJoin([]string{"firewall-cmd", "--permanent", "--zone=" + zone, "--add-port=" + port + "/" + spec.Proto}),
				"firewall-cmd --reload",
			}
		} else {
			out.Commands = []string{
				shellJoin([]string{"firewall-cmd", "--permanent", "--zone=" + zone, "--add-rich-rule=" + fwRichRule(spec, allow)}),
				"firewall-cmd --reload",
			}
		}
	case fwBackendIptables:
		cmd, err := iptablesCommand(spec, allow)
		if err != nil {
			return out, err
		}
		out.Commands = []string{shellJoin(cmd)}
	}
	return out, nil
}

// fwDeleteCommand resolves a rule ID to its native delete command, enforcing
// the guard. Callers holding fwMu must already hold it — this re-lists state,
// so apply paths resolve-then-delete under the same lock.
func fwDeleteCommand(backend, id string, protected []int) (string, string, error) {
	zone := ""
	if backend == fwBackendFirewalld {
		zone = firewalldZone()
	}
	// Find the rule to enforce the protected-allow guard.
	var st shared.FirewallStatus
	st.ProtectedPorts = protected
	st.Backend = backend
	var err error
	switch backend {
	case fwBackendUFW:
		err = ufwStatus(&st)
	case fwBackendFirewalld:
		err = firewalldStatus(&st)
	case fwBackendIptables:
		err = iptablesStatus(&st)
	default:
		return "", "", fmt.Errorf("backend %q is not editable", backend)
	}
	if err != nil {
		return "", "", err
	}
	var found *shared.FirewallRule
	all := append(slices.Clone(st.Rules), st.Rules6...)
	for i := range all {
		if all[i].ID == id {
			found = &all[i]
			break
		}
	}
	if found == nil || found.ID == "" {
		return "", "", fmt.Errorf("rule %q no longer exists — reload and retry", id)
	}
	warning := ""
	if found.Protected {
		warning = fmt.Sprintf("allows protected port %s — deleting may cut off SSH", found.Port)
	}
	switch backend {
	case fwBackendUFW:
		return shellJoin([]string{"ufw", "--force", "delete", id}), warning, nil
	case fwBackendFirewalld:
		op, err := firewalldDelete(zone, id)
		if err != nil {
			return "", "", err
		}
		return shellJoin([]string{"firewall-cmd", "--permanent", "--zone=" + zone, op}) + " && firewall-cmd --reload", warning, nil
	case fwBackendIptables:
		cmd, err := iptablesDeleteArgs(id)
		if err != nil {
			return "", "", err
		}
		return shellJoin(cmd), warning, nil
	}
	return "", "", fmt.Errorf("unreachable")
}

func (c *linuxCollector) FirewallAllow(spec shared.FirewallRuleSpec) (shared.FirewallMutation, error) {
	var res shared.FirewallMutation
	spec, err := validateFWSpec(spec)
	if err != nil {
		return res, err
	}
	if spec.Action != "allow" {
		return res, fmt.Errorf("action must be allow")
	}
	if spec.Port == "" {
		return res, fmt.Errorf("refusing allow-all: set a port or a source")
	}
	fwMu.Lock()
	defer fwMu.Unlock()
	backend := detectFirewall()
	if err := oneFamily(backend, spec); err != nil {
		return res, err
	}
	switch backend {
	case fwBackendUFW:
		err = ufwRun(spec, true)
	case fwBackendFirewalld:
		err = firewalldRun(spec, true)
	case fwBackendIptables:
		err = iptablesRun(spec, true)
	default:
		err = fmt.Errorf("no editable firewall backend")
	}
	if err != nil {
		return res, err
	}
	res.OK = true
	return res, nil
}

func (c *linuxCollector) FirewallDeny(spec shared.FirewallRuleSpec) (shared.FirewallMutation, error) {
	var res shared.FirewallMutation
	spec, err := validateFWSpec(spec)
	if err != nil {
		return res, err
	}
	if spec.Action != "deny" {
		return res, fmt.Errorf("action must be deny")
	}
	warning, err := guardDeny(spec, c.protectedPorts())
	if err != nil {
		return res, err
	}
	fwMu.Lock()
	defer fwMu.Unlock()
	backend := detectFirewall()
	if err := oneFamily(backend, spec); err != nil {
		return res, err
	}
	switch backend {
	case fwBackendUFW:
		err = ufwRun(spec, false)
	case fwBackendFirewalld:
		err = firewalldRun(spec, false)
	case fwBackendIptables:
		err = iptablesRun(spec, false)
	default:
		err = fmt.Errorf("no editable firewall backend")
	}
	if err != nil {
		return res, err
	}
	res.OK = true
	res.Warning = joinNotes(warning, c.denyNotes(backend, spec))
	return res, nil
}

func (c *linuxCollector) FirewallDelete(req shared.FirewallDeleteRequest) (shared.FirewallMutation, error) {
	var res shared.FirewallMutation
	backend := detectFirewall()
	switch backend {
	case fwBackendNone, fwBackendNFT:
		return res, fmt.Errorf("backend %q is not editable", backend)
	}
	// Rule ids are positions, so one read from another firewall would delete
	// whatever happens to sit at that number here.
	if req.Backend != "" && req.Backend != backend {
		return res, fmt.Errorf("the active firewall changed from %s to %s — reload and retry", req.Backend, backend)
	}
	fwMu.Lock()
	defer fwMu.Unlock()
	_, warning, err := fwDeleteCommand(backend, strings.TrimSpace(req.ID), c.protectedPorts())
	if err != nil {
		return res, err
	}
	if warning != "" && !req.Force {
		return res, fmt.Errorf("%s — confirm explicitly to proceed", warning)
	}
	switch backend {
	case fwBackendUFW:
		err = ufwDelete(req.ID)
	case fwBackendFirewalld:
		var op string
		op, err = firewalldDelete(firewalldZone(), req.ID)
		if err == nil {
			_, err = runCmd(30*time.Second, "firewall-cmd",
				"--permanent", "--zone="+firewalldZone(), op)
			if err == nil {
				_, err = runCmd(30*time.Second, "firewall-cmd", "--reload")
			}
		}
		if err != nil {
			err = fmt.Errorf("firewall-cmd: %v", err)
		}
	case fwBackendIptables:
		err = iptablesDelete(req.ID)
	}
	if err != nil {
		return res, err
	}
	res.OK = true
	res.Warning = warning
	return res, nil
}

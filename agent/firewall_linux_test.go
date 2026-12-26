package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"beacle/shared"
)

// What `iptables -S INPUT` prints on an Oracle Cloud Ubuntu image.
const oracleInput = `-P INPUT ACCEPT
-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT
-A INPUT -p icmp -j ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -p udp -m udp --sport 123 -j ACCEPT
-A INPUT -p tcp -m state --state NEW -m tcp --dport 22 -j ACCEPT
-A INPUT -j REJECT --reject-with icmp-host-prohibited`

func TestIptablesRulesAreNumberedByPosition(t *testing.T) {
	rules, def := parseIptablesRules(oracleInput)
	if def != "allow" {
		t.Errorf("default incoming = %q, want allow (the policy line)", def)
	}
	if len(rules) != 6 {
		t.Fatalf("want 6 rules, got %d", len(rules))
	}
	ssh := rules[4]
	if ssh.ID != "5" || ssh.Proto != "tcp" || ssh.Port != "22" || ssh.Action != "allow" {
		t.Errorf("ssh rule = %+v", ssh)
	}
	if last := rules[5]; last.ID != "6" || last.Action != "deny" {
		t.Errorf("trailing REJECT = %+v", last)
	}
}

func TestActiveFirewallDetection(t *testing.T) {
	if ufwActive("Status: inactive\n") || !ufwActive("Status: active\nLogging: on\n") {
		t.Error("ufw status misread")
	}
	if !iptablesFilters(oracleInput) {
		t.Error("the Oracle ruleset filters")
	}
	if !iptablesFilters("-P INPUT DROP") {
		t.Error("a DROP policy filters")
	}
	if iptablesFilters("-P INPUT ACCEPT\n-A INPUT -j ts-input\n-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd") {
		t.Error("other programs' chains are not a firewall the user set up")
	}
}

func TestBlockGoesInFrontOfAllows(t *testing.T) {
	rules, _ := parseIptablesRules(oracleInput)
	// Behind "established", in front of icmp and everything after it.
	if at := iptablesDenyAt(rules); at != 2 {
		t.Errorf("position %d, want 2", at)
	}
	own, _ := parseIptablesRules("-P INPUT ACCEPT\n-A INPUT -j ts-input\n-A INPUT -i lo -j ACCEPT\n-A INPUT -s 10.0.0.0/8 -m state --state RELATED,ESTABLISHED -j ACCEPT")
	if at := iptablesDenyAt(own); at != 3 {
		t.Errorf("position %d, want 3", at)
	}
	got := strings.Join(iptablesArgs(shared.FirewallRuleSpec{Port: "80", Proto: "tcp"}, false, 2), " ")
	if got != "-I INPUT 2 ! -i lo -p tcp -m tcp --dport 80 -m conntrack --ctstate NEW -j DROP -m comment --comment beacle" {
		t.Error(got)
	}
	if r := parseIptablesLine("-A INPUT ! -i lo -p tcp -m tcp --dport 80 -j DROP", 1); r.Interface != "" || fwUnread(r.Raw) {
		t.Errorf("our own block is misread: %+v", r)
	}
	// A source that holds this server's own address must not cut it off.
	got = strings.Join(iptablesArgs(shared.FirewallRuleSpec{Port: "80", Proto: "tcp", Source: "0.0.0.0/0"}, false, 2), " ")
	if !strings.Contains(got, "! -i lo -s 0.0.0.0/0") || fwUnread("-A INPUT "+strings.TrimPrefix(got, "-I INPUT 2 ")) {
		t.Error(got)
	}
	// An allow goes in front of the final REJECT, or it would do nothing.
	if at := iptablesAllowAt(rules, shared.FirewallRuleSpec{Port: "8080", Proto: "tcp"}); at != len(rules) {
		t.Errorf("allow at %d, want %d", at, len(rules))
	}
	if at := iptablesAllowAt(own, shared.FirewallRuleSpec{Port: "8080", Proto: "tcp"}); at != 0 {
		t.Errorf("allow at %d, want appended", at)
	}
	if c := sanitizeFWComment("don't open"); c != "dont open" {
		t.Errorf("comment %q", c)
	}
	ufw := ufwCommands(shared.FirewallRuleSpec{Source: "203.0.113.7"}, false)
	if len(ufw) != 3 || !strings.Contains(ufw[2], "prepend") {
		t.Errorf("ufw block: %q", ufw)
	}
}

func TestDenyGuard(t *testing.T) {
	for _, src := range []string{"", "0.0.0.0/0", "::/0", "127.0.0.0/8", "100.64.0.0/10"} {
		if _, err := guardDeny(shared.FirewallRuleSpec{Port: "22", Proto: "tcp", Source: src}, []int{22}); err == nil {
			t.Errorf("SSH blocked for %q", src)
		}
	}
	if _, err := guardDeny(shared.FirewallRuleSpec{Port: "22", Proto: "tcp", Source: "203.0.113.7"}, []int{22}); err != nil {
		t.Error(err)
	}
}

func TestSSHSessionPortIsOurs(t *testing.T) {
	out := `Recv-Q Send-Q Local Address:Port Peer Address:Port Process
0      0          10.0.0.2:2222   203.0.113.7:50066 users:(("sshd",pid=1,fd=4))
0      0          10.0.0.2:443    203.0.113.8:50067 users:(("caddy",pid=2,fd=4))`
	if got := parseSSHSessionPorts(out); len(got) != 1 || got[0] != 2222 {
		t.Errorf("got %v, want the port on this server", got)
	}
}

func TestSSHPortsHoweverTheyAreSet(t *testing.T) {
	got := parseSSHConfigPorts("Port=2201\nport \"2202\"\n ListenAddress 0.0.0.0:2203 # x\nListenAddress [::]:2204\nListenAddress 10.0.0.1\nListenAddress ::1\n#Port 1\n")
	if fmt.Sprint(got) != "[2201 2202 2203 2204]" {
		t.Errorf("config: %v", got)
	}
	live := parseSSHListeners(`LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("sshd",pid=1,fd=3))
LISTEN 0 128 127.0.0.1:6010 0.0.0.0:* users:(("sshd-session",pid=2,fd=4))
LISTEN 0 128 *:443 *:* users:(("caddy",pid=3,fd=4))`)
	if fmt.Sprint(live) != "[2222]" {
		t.Errorf("listening: %v", live)
	}
	if got := parseSSHSessionPorts("0 0 10.0.0.2:2222 203.0.113.7:1 users:((\"sshd-session\",pid=1,fd=4))"); len(got) != 1 {
		t.Errorf("sshd-session: %v", got)
	}
}

func TestSourceWrittenAsIPv6(t *testing.T) {
	for in, want := range map[string]string{"::ffff:10.0.0.2": "10.0.0.2", "::ffff:10.0.0.0/120": "10.0.0.0/24",
		"::FFFF:a00:2": "10.0.0.2", "10.0.0.0/8": "10.0.0.0/8", "2001:db8::1": "2001:db8::1", "::ffff:10.0.0.2/64": "", "fe80::1%eth0": "", "x": ""} {
		if got, err := unmapSource(in); got != want || (err == nil) != (want != "") {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
}

func TestIPv6RulesAreTheirOwn(t *testing.T) {
	if got, err := iptablesDeleteArgs("6:3"); err != nil || strings.Join(got, " ") != "ip6tables -D INPUT 3" {
		t.Errorf("%v %v", got, err)
	}
	if got, err := iptablesDeleteArgs("3"); err != nil || got[0] != "iptables" {
		t.Errorf("%v %v", got, err)
	}
	for _, id := range []string{"6:", "6:-x", "x"} {
		if _, err := iptablesDeleteArgs(id); err == nil {
			t.Errorf("accepted %q", id)
		}
	}
	spec := shared.FirewallRuleSpec{Action: "deny", Proto: "tcp", Port: "80", IPv6: true}
	if err := oneFamily(fwBackendUFW, spec); err == nil {
		t.Error("an IPv6-only rule given to ufw")
	}
	spec.Source = "203.0.113.7"
	if _, err := validateFWSpec(spec); err == nil {
		t.Error("an IPv4 source in an IPv6 rule")
	}
}

func TestDetectCloud(t *testing.T) {
	for _, c := range []struct{ file, text, want string }{
		{"class/dmi/id/chassis_asset_tag", "OracleCloud.com", "oracle"},
		{"class/dmi/id/product_name", "Google Compute Engine", "google"},
		{"class/dmi/id/sys_vendor", "Amazon EC2", "aws"},
		{"class/dmi/id/board_asset_tag", "i-0abc1234", "aws"},
		{"class/dmi/id/bios_version", "4.11.amazon", "aws"},
		{"hypervisor/uuid", "ec2e1916-9099", "aws"},
		{"class/dmi/id/sys_vendor", "QEMU", ""},
	} {
		dir := t.TempDir()
		p := filepath.Join(dir, c.file)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		_ = os.WriteFile(p, []byte(c.text+"\n"), 0o644)
		if got := detectCloud(dir); got != c.want {
			t.Errorf("%s=%s: %q, want %q", c.file, c.text, got, c.want)
		}
	}
}

// ufw leaves one space after a long address.
func TestUfwLongAddressColumns(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "ufw"), []byte("#!/bin/sh\ncat <<'E'\nStatus: active\n\n[ 1] 2a01:4f8:c012:abcd::1 22 ALLOW IN    Anywhere (v6)\nE\n"), 0o700)
	t.Setenv("PATH", dir+":/usr/bin:/bin")
	st := shared.FirewallStatus{ProtectedPorts: []int{22}}
	if err := ufwStatus(&st); err != nil || len(st.Rules) != 1 || st.Rules[0].Port != "22" || !st.Rules[0].Protected {
		t.Fatalf("%v %+v", err, st.Rules)
	}
}

func TestUfwRuleForOneServerAddress(t *testing.T) {
	for to, want := range map[string]string{
		"2001:db8:77::/64 18084/tcp": "18084/tcp",
		"10.0.0.1 22":                "22",
		"2001:db8::1":                "",
		"22/tcp":                     "22/tcp",
		"Anywhere":                   "Anywhere",
	} {
		if got, _ := ufwDest(to); got != want {
			t.Errorf("%q: %q, want %q", to, got, want)
		}
	}
	p := shared.NetPort{Protocol: "tcp", Port: 18084, Addresses: []string{"0.0.0.0"}}
	portReach(&p, shared.FirewallStatus{Backend: fwBackendUFW, Enabled: true, DefaultIncoming: "deny", Rules: []shared.FirewallRule{
		{Action: "allow", Proto: "tcp", Port: "18084", Raw: "[ 1] 2001:db8:77::/64 18084/tcp  ALLOW IN  Anywhere (v6)"},
	}})
	if p.Reach != "unknown" {
		t.Errorf("reach %s/%s", p.Reach, p.Why)
	}
}

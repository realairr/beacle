package main

import (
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
	if got != "-I INPUT 2 ! -i lo -p tcp -m tcp --dport 80 -j DROP -m comment --comment beacle" {
		t.Error(got)
	}
	if r := parseIptablesLine("-A INPUT ! -i lo -p tcp -m tcp --dport 80 -j DROP", 1); r.Interface != "" || fwUnread(r.Raw) {
		t.Errorf("our own block is misread: %+v", r)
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

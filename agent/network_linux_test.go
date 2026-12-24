//go:build linux

package main

import (
	"testing"

	"beacle/shared"
)

func TestPortReach(t *testing.T) {
	oracle, oracleDefault := parseIptablesRules(`-P INPUT ACCEPT
-A INPUT -j ts-input
-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT
-A INPUT -p icmp -j ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -p tcp -m state --state NEW -m tcp --dport 22 -j ACCEPT
-A INPUT -s 10.0.0.0/24 -p tcp -m tcp --dport 9100 -j ACCEPT
-A INPUT -i wg0 -j ACCEPT
-A INPUT -p tcp -m limit --limit 5/min -m tcp --dport 7000 -j ACCEPT
-A INPUT -j REJECT --reject-with icmp-host-prohibited`)
	ipt := shared.FirewallStatus{Backend: "iptables", Enabled: true, Rules: oracle, DefaultIncoming: oracleDefault}
	ufw := shared.FirewallStatus{Backend: "ufw", Enabled: true, DefaultIncoming: "deny", Rules: []shared.FirewallRule{
		{Action: "allow", Port: "22", Proto: "any", Comment: "OpenSSH"},
		{Action: "deny", Port: "80", Proto: "tcp"},
		{Action: "allow", Port: "80,443", Proto: "tcp"},
		{Action: "allow", Port: "Strange App", Proto: "any"},
	}}
	ufwPlain := ufw
	ufwPlain.Rules = ufw.Rules[:3]
	off := ufw
	off.Enabled = false
	fwd := shared.FirewallStatus{Backend: "firewalld", Enabled: true, Rules: []shared.FirewallRule{
		{Action: "allow", Port: "80", Proto: "tcp"}, {Action: "deny", Port: "80", Proto: "tcp"}}}
	custom, _ := parseIptablesRules("-P INPUT DROP\n-A INPUT -j my-rules")
	chain := shared.FirewallStatus{Backend: "iptables", Enabled: true, Rules: custom, DefaultIncoming: "deny"}

	any := []string{"0.0.0.0", "::"}
	for _, c := range []struct {
		name  string
		st    shared.FirewallStatus
		port  int
		proto string
		addrs []string
		reach string
		why   string
		det   string
	}{
		{"loopback", off, 5432, "tcp", []string{"127.0.0.1", "::1"}, "server", "loopback", ""},
		{"private address", off, 5432, "tcp", []string{"127.0.0.1", "10.0.0.5"}, "some", "address", "10.0.0.5"},
		{"no firewall", off, 3000, "tcp", any, "internet", "no_firewall", ""},
		{"state NEW is a plain allow", ipt, 22, "tcp", any, "internet", "rule", ""},
		{"sources and interface", ipt, 9100, "tcp", any, "some", "rule", "10.0.0.0/24, wg0"},
		{"interface only", ipt, 5000, "tcp", any, "some", "rule", "wg0"},
		{"limited allow is not called closed", ipt, 7000, "tcp", any, "unknown", "unknown", ""},
		{"ufw app", ufwPlain, 22, "tcp", any, "internet", "rule", ""},
		{"first rule wins", ufwPlain, 80, "tcp", any, "nobody", "rule", ""},
		{"list", ufwPlain, 443, "tcp", any, "internet", "rule", ""},
		{"wrong protocol", ufwPlain, 443, "udp", any, "nobody", "default", ""},
		{"unreadable rule", ufw, 9999, "tcp", any, "unknown", "unknown", ""},
		{"firewalld denies first", fwd, 80, "tcp", any, "nobody", "rule", ""},
		{"own chain", chain, 80, "tcp", any, "unknown", "unknown", ""},
	} {
		p := shared.NetPort{Port: c.port, Protocol: c.proto, Addresses: c.addrs}
		portReach(&p, c.st)
		if p.Reach != c.reach || p.Why != c.why || p.Detail != c.det {
			t.Errorf("%s: got %s/%s/%q, want %s/%s/%q", c.name, p.Reach, p.Why, p.Detail, c.reach, c.why, c.det)
		}
	}
}

func TestParseListeners(t *testing.T) {
	ports := parseListeners(`tcp LISTEN 0 4096 127.0.0.1:8080 0.0.0.0:* users:(("app",pid=7,fd=3))
tcp LISTEN 0 4096 0.0.0.0:8080 0.0.0.0:* users:(("app",pid=7,fd=4))
udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*
tcp LISTEN 0 4096 [::]:22 [::]:*`)
	if len(ports) != 3 || ports[2].Port != 8080 || len(ports[2].Addresses) != 2 || ports[2].PID != 7 {
		t.Fatalf("%+v", ports)
	}
	if ports[1].Addresses[0] != "127.0.0.53" {
		t.Fatalf("zone kept: %+v", ports[1])
	}
}

func TestParseConnections(t *testing.T) {
	got := parseConnections(`0 0 10.0.0.1:443 198.51.100.7:5001 users:(("caddy",pid=1,fd=3))
0 0 10.0.0.1:443 198.51.100.7:5002 users:(("caddy",pid=1,fd=4))
0 0 [::ffff:10.0.0.1]:22 [::ffff:198.51.100.9]:5003 users:(("sshd",pid=2,fd=3))
0 0 10.0.0.1:40000 10.0.0.2:5432 users:(("api",pid=3,fd=3))
0 0 127.0.0.1:1 127.0.0.1:2`, map[int]bool{443: true, 22: true}, []int{22})
	want := []shared.NetConnection{
		{Address: "198.51.100.7", Port: 443, Inbound: true, Process: "caddy", Count: 2},
		{Address: "198.51.100.9", Port: 22, Inbound: true, Process: "sshd", Count: 1, SSH: true},
		{Address: "10.0.0.2", Port: 5432, Process: "api", Count: 1},
	}
	if len(got) != len(want) {
		t.Fatalf("%+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%d: %+v want %+v", i, got[i], want[i])
		}
	}
}

func TestFirewallProfiles(t *testing.T) {
	ports, proto := parseUfwApp("Profile: OpenSSH\nTitle: Secure shell\nDescription: x\n\nPort:\n  22/tcp\n")
	if ports != "22" || proto != "tcp" || !fwPortCovers(ports, 22) {
		t.Fatalf("OpenSSH: %q %q", ports, proto)
	}
	if ports, proto = parseUfwApp("Profile: Samba\n\nPorts:\n  137,138/udp\n  139,445/tcp\n"); ports != "137,138,139,445" || proto != "any" {
		t.Fatalf("Samba: %q %q", ports, proto)
	}
	if ports, proto = parseFwService("ssh\n  ports: 22/tcp\n  protocols: \n", "ssh"); ports != "22" || proto != "tcp" {
		t.Fatalf("firewalld: %q %q", ports, proto)
	}
}

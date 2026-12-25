//go:build linux

package main

import (
	"strings"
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
	// Rules with conditions nobody reads must not close a port.
	flags, _ := parseIptablesRules("-P INPUT ACCEPT\n-A INPUT -p tcp -m tcp --tcp-flags FIN,SYN FIN -j DROP\n-A INPUT -p tcp -m geoip --source-country XX -m tcp --dport 80 -j DROP")
	odd := shared.FirewallStatus{Backend: "iptables", Enabled: true, Rules: flags, DefaultIncoming: "allow"}
	listed := func(raw string, r shared.FirewallRule) shared.FirewallRule { r.Raw = raw; return r }
	out := shared.FirewallStatus{Backend: "ufw", Enabled: true, DefaultIncoming: "allow", Rules: []shared.FirewallRule{
		listed("[ 1] 80                         DENY OUT    Anywhere                   (out)", shared.FirewallRule{Action: "deny", Port: "80", Proto: "any"}),
		listed("[ 2] 80 (v6)                    DENY IN     Anywhere (v6)", shared.FirewallRule{Action: "deny", Port: "80", Proto: "any"})}}
	blocked := shared.FirewallStatus{Backend: "ufw", Enabled: true, DefaultIncoming: "allow", Rules: []shared.FirewallRule{
		listed("[ 1] 80/tcp                     DENY IN     Anywhere                   # no web", shared.FirewallRule{Action: "deny", Port: "80", Proto: "tcp"})}}
	rich := shared.FirewallStatus{Backend: "firewalld", Enabled: true, DefaultIncoming: "allow", Rules: []shared.FirewallRule{
		parseFwRichRule(`rule family="ipv4" destination address="192.0.2.1" drop`),
		parseFwRichRule(`rule service name="ssh" drop`)}}
	custom, _ := parseIptablesRules("-P INPUT DROP\n-A INPUT -j my-rules")
	chain := shared.FirewallStatus{Backend: "iptables", Enabled: true, Rules: custom, DefaultIncoming: "deny"}

	ufwFour := out
	ufwFour.Rules, _ = splitUfw(out.Rules)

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
		{"private address, closed", ufwPlain, 80, "tcp", []string{"10.0.0.5"}, "nobody", "rule", ""},
		{"private address, open", ufwPlain, 443, "tcp", []string{"10.0.0.5"}, "some", "address", "10.0.0.5"},
		{"Tailscale goes around the firewall", ufwPlain, 80, "tcp", []string{"100.64.0.5"}, "some", "address", "100.64.0.5"},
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
		{"unread conditions close nothing", odd, 80, "tcp", any, "internet", "default", ""},
		{"outgoing and IPv6 blocks close nothing", ufwFour, 80, "tcp", any, "internet", "default", ""},
		{"a plain ufw block", blocked, 80, "tcp", any, "nobody", "rule", ""},
		{"firewalld rules for something else", rich, 80, "tcp", any, "internet", "default", ""},
		{"own chain", chain, 80, "tcp", any, "unknown", "unknown", ""},
	} {
		p := shared.NetPort{Port: c.port, Protocol: c.proto, Addresses: c.addrs}
		portReach(&p, c.st)
		if p.Reach != c.reach || p.Why != c.why || p.Detail != c.det {
			t.Errorf("%s: got %s/%s/%q, want %s/%s/%q", c.name, p.Reach, p.Why, p.Detail, c.reach, c.why, c.det)
		}
	}
}

// Rules that once were read as something they are not, each on port 80.
func TestPortReachDoesNotGuess(t *testing.T) {
	for _, c := range []struct{ rule, policy, reach string }{
		{"! -p udp -j ACCEPT", "DROP", "unknown"},
		{"-p tcp -m tcp ! --dport 22 -j ACCEPT", "DROP", "unknown"},
		{"-p tcp -m multiport ! --dports 22,23 -j ACCEPT", "DROP", "unknown"},
		{"-m conntrack ! --ctstate INVALID -j ACCEPT", "DROP", "unknown"},
		{"-j LOGACCEPT", "DROP", "unknown"},
		{"-j MARKET", "DROP", "unknown"},
		{"-j DOCKER-mine", "DROP", "unknown"},
		{"-j LOG_ok", "DROP", "unknown"},
		{"-j LOG --log-prefix x", "DROP", "nobody"},
		{`-p tcp -m tcp --dport 80 -m comment --comment "web -p udp --state ESTABLISHED" -j ACCEPT`, "DROP", "internet"},
	} {
		rules, def := parseIptablesRules("-P INPUT " + c.policy + "\n-A INPUT " + c.rule)
		p := shared.NetPort{Port: 80, Protocol: "tcp", Addresses: []string{"0.0.0.0"}}
		portReach(&p, shared.FirewallStatus{Backend: "iptables", Enabled: true, Rules: rules, DefaultIncoming: def})
		if p.Reach != c.reach {
			t.Errorf("%s: %s, want %s", c.rule, p.Reach, c.reach)
		}
	}
	// A comment is not an outgoing rule.
	p := shared.NetPort{Port: 80, Protocol: "tcp", Addresses: []string{"0.0.0.0"}}
	portReach(&p, shared.FirewallStatus{Backend: "ufw", Enabled: true, DefaultIncoming: "deny", Rules: []shared.FirewallRule{
		{Action: "allow", Port: "80", Proto: "tcp", Raw: "[ 1] 80/tcp    ALLOW IN    Anywhere    # no DENY FWD (v6)"}}})
	if p.Reach != "internet" {
		t.Errorf("comment: %s", p.Reach)
	}
}

func TestIPv6IsAskedSeparately(t *testing.T) {
	// Blocked for IPv4 only, with incoming allowed: IPv6 still gets in.
	four, six := splitUfw([]shared.FirewallRule{
		{Action: "deny", Port: "80", Proto: "tcp", Raw: "[ 1] 80/tcp    DENY IN    Anywhere"},
		{Action: "allow", Source: "2001:db8::/32", Proto: "any", Raw: "[ 2] Anywhere    ALLOW IN    2001:db8::/32"}})
	port := shared.NetPort{Port: 80, Protocol: "tcp", Addresses: []string{"::"}}
	p, q := port, port
	portReach(&p, shared.FirewallStatus{Backend: "ufw", Enabled: true, DefaultIncoming: "allow", Rules: four})
	portReach(&q, shared.FirewallStatus{Backend: "ufw", Enabled: true, DefaultIncoming: "allow", Rules: six})
	addIPv6(&p, q, true)
	if p.Reach != "internet" || p.Why != "ipv6" {
		t.Errorf("%+v", p)
	}
	outside := parseUfwOutside(`-P INPUT DROP
-A INPUT -p tcp -m tcp --dport 18084 -j ACCEPT
-A INPUT -j ufw-before-input
-A INPUT -p tcp -m tcp --dport 9 -j ACCEPT`, `-A ufw-before-input -i lo -j ACCEPT
-A ufw-before-input -p icmp -m icmp --icmp-type 8 -j ACCEPT
-A ufw-before-input -p udp -m udp --sport 67 --dport 68 -j ACCEPT
-A ufw-before-input -d 224.0.0.251/32 -p udp -m udp --dport 5353 -j ACCEPT
-A ufw-before-input -p tcp -m tcp --dport 18085 -j ACCEPT`)
	if len(outside) != 2 || outside[0].Port != "18084" || outside[1].Port != "18085" || outside[0].ID != "" {
		t.Errorf("outside ufw: %+v", outside)
	}
	if ports := parseListeners(`tcp LISTEN 0 4096 *:18084 *:* users:(("app",pid=7,fd=3))`); !listensPublicV6(ports[0].Addresses) {
		t.Errorf("a dual-stack socket: %+v", ports)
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

// Real `nft --json` shapes: Fail2Ban's own table, and a firewall as the nft
// wiki writes it.
func TestNftReach(t *testing.T) {
	chain := func(table, policy string) string {
		return `{"chain":{"family":"inet","table":"` + table + `","name":"input","handle":1,"type":"filter","hook":"input","prio":0,"policy":"` + policy + `"}}`
	}
	rule := func(table, expr string) string {
		return `{"rule":{"family":"inet","table":"` + table + `","chain":"input","handle":4,"expr":[` + expr + `]}}`
	}
	match := func(left, right string) string {
		return `{"match":{"op":"==","left":{` + left + `},"right":` + right + `}}`
	}
	tcp := func(right string) string { return match(`"payload":{"protocol":"tcp","field":"dport"}`, right) }
	from := func(right string) string { return match(`"payload":{"protocol":"ip","field":"saddr"}`, right) }
	const accept, drop = `{"accept":null}`, `{"drop":null}`
	f2b := []string{chain("f2b-table", "accept"), rule("f2b-table", tcp("22")+","+from(`"@addr-set-sshd"`)+`,{"reject":{"type":"icmp"}}`)}
	base := []string{chain("filter", "drop"),
		rule("filter", `{"match":{"op":"in","left":{"ct":{"key":"state"}},"right":["established","related"]}},`+accept),
		rule("filter", match(`"meta":{"key":"iifname"}`, `"lo"`)+","+accept),
		rule("filter", match(`"payload":{"protocol":"icmp","field":"type"}`, `"echo-request"`)+","+accept)}
	with := func(l []string, more ...string) []string { return append(append([]string{}, l...), more...) }

	for _, c := range []struct {
		name    string
		objects []string
		filters bool
		reach   string
	}{
		{"only Fail2Ban", f2b, false, "internet"},
		{"nothing opens it", base, true, "nobody"},
		{"in a set of ports", with(base, rule("filter", tcp(`{"set":[80,22]}`)+","+accept)), true, "internet"},
		{"other ports", with(base, rule("filter", tcp(`{"set":[80,{"range":[8000,8100]}]}`)+","+accept)), true, "nobody"},
		{"from one network", with(base, rule("filter", from(`{"prefix":{"addr":"10.0.0.0","len":8}}`)+","+tcp("22")+","+accept)), true, "some"},
		{"condition we do not read", with(base, rule("filter", `{"limit":{"rate":5}},`+tcp("22")+","+accept)), true, "unknown"},
		{"negated", with(base, rule("filter", `{"match":{"op":"!=","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":80}},`+accept)), true, "unknown"},
		{"jump to a chain of their own", with(base, rule("filter", `{"jump":{"target":"mine"}}`)), true, "unknown"},
		{"only counts", with(base, rule("filter", tcp("22")+`,{"counter":{"packets":1,"bytes":1}}`)), true, "nobody"},
		{"every chain has to agree", with(f2b, with(base, rule("filter", tcp("22")+","+accept))...), true, "internet"},
		{"a second chain drops it", with(base, rule("filter", tcp("22")+","+accept), chain("mine", "accept"), rule("mine", tcp("22")+","+drop)), true, "nobody"},
	} {
		chains, err := parseNft([]byte(`{"nftables":[{"metainfo":{"version":"1.0.9"}},` + strings.Join(c.objects, ",") + `]}`))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := nftFilters(chains); got != c.filters {
			t.Errorf("%s: counts as a firewall = %v", c.name, got)
		}
		p := shared.NetPort{Port: 22, Protocol: "tcp", Addresses: []string{"0.0.0.0"}}
		nftReach(&p, chains, false)
		if p.Reach != c.reach {
			t.Errorf("%s: %s (%s), want %s", c.name, p.Reach, p.Why, c.reach)
		}
	}
}

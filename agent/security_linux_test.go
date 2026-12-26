//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"beacle/shared"
)

func TestSSHLines(t *testing.T) {
	for _, c := range []struct {
		line, user, ip string
		ok             bool
	}{
		{"Accepted publickey for deploy from 198.51.100.9 port 5000 ssh2: ED25519 SHA256:abc", "deploy", "198.51.100.9", true},
		{"Accepted publickey for deploy from 198.51.100.9 port 5000 ssh2: RSA-CERT SHA256:abc ID x (serial 1) CA RSA SHA256:zzz", "deploy", "198.51.100.9", true},
		{"Failed password for invalid user admin from 192.0.2.8 port 1 ssh2", "admin", "192.0.2.8", false},
		// The name is the attacker's to choose; the address is not.
		// Which of two is real cannot be told, so neither is named.
		{"Invalid user x from 1.1.1.1 port 22 from 192.0.2.8 port 40", "x from 1.1.1.1 port 22", "", false},
		{"Accepted publickey for root from 192.0.2.8 port 1 ssh2: RSA-CERT SHA256:abc ID x from 1.1.1.1 port 2", "root", "192.0.2.8", true},
		{"Connection closed by invalid user  192.0.2.8 port 40 [preauth]", "", "192.0.2.8", false},
		{"Connection closed by authenticating user root ::ffff:192.0.2.8 port 40 [preauth]", "root", "192.0.2.8", false},
	} {
		e, ok := parseSSHLine(c.line)
		if !ok || e.user != c.user || e.ip != c.ip || e.ok != c.ok {
			t.Errorf("%q: %+v %v", c.line, e, ok)
		}
	}
	if e, _ := parseSSHLine("Failed publickey for root from 192.0.2.8 port 1 ssh2: RSA-CERT SHA256:abc ID x from 1.1.1.1 port 2"); e.ip != "" {
		t.Errorf("an address from a certificate's ID was named: %+v", e)
	}
	if _, ok := parseSSHLine("Invalid user Accepted password for root from 1.1.1.1 port 1 ssh2 from nowhere"); ok {
		t.Error("a line without an address was read")
	}
}

func TestSyslogTime(t *testing.T) {
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	const msg = " host sshd[12]: Invalid user bob from 192.0.2.8 port 40"
	for line, want := range map[string]time.Time{
		"Dec 31 23:00:00" + msg:                     time.Date(2025, 12, 31, 23, 0, 0, 0, time.UTC),
		"Jan  2 11:00:00" + msg:                     time.Date(2026, 1, 2, 11, 0, 0, 0, time.UTC),
		"2026-01-02T12:00:00.5+01:00" + msg:         time.Date(2026, 1, 2, 11, 0, 0, 5e8, time.UTC),
		"Jan  2 11:00:00 host other[1]: sshd" + msg: {},
	} {
		e, ok := parseSyslogSSH(line, now)
		if ok != !want.IsZero() || (ok && !e.at.Equal(want)) {
			t.Errorf("%q: %v %v", line, e.at, ok)
		}
	}
}

func TestSummarizeSSH(t *testing.T) {
	now := time.Now()
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	logins, failed, total := summarizeSSH([]sshEvent{
		{at: ago(time.Hour), ok: true, user: "deploy", ip: "192.0.2.1"},
		{at: ago(48 * time.Hour), ok: true, user: "deploy", ip: "198.51.100.9"},
		{at: ago(30 * time.Hour), user: "old", ip: "192.0.2.3", port: "1"},
		{at: ago(3 * time.Minute), user: "root", ip: "192.0.2.2", port: "1", counted: true},
		{at: ago(2 * time.Minute), user: "root", ip: "192.0.2.2", port: "1", counted: true},
		{at: ago(1 * time.Minute), user: "root", ip: "192.0.2.2", port: "1"},
		{at: ago(1 * time.Minute), user: "bob", ip: "192.0.2.2", port: "2"},
		{at: ago(1 * time.Minute), user: "bob", ip: "192.0.2.2", port: "2"},
	}, now)
	if len(logins) != 2 || !logins[0].NewAddress || logins[1].NewAddress {
		t.Errorf("logins %+v", logins)
	}
	if total != 3 || len(failed) != 1 || failed[0].Attempts != 3 || strings.Join(failed[0].Users, ",") != "root,bob" {
		t.Errorf("failed %+v total %d", failed, total)
	}
}

func TestAccounts(t *testing.T) {
	now := time.Now()
	list := parseAccounts(`root:x:0:0:root:/root:/bin/bash
daemon:x:1:1::/:/usr/sbin/nologin
deploy:x:1000:1000::/home/deploy:/bin/bash
gone:x:1001:1001::/home/gone:/bin/bash
ops:x:1002:27::/home/ops:/bin/bash
box:x:1003:1003::/home/box:/bin/sh`, `root:*:1:0:9:7:::
deploy:$y$hash:1:0:9:7:::
gone:$y$hash:1:0:9:7::1:
ops:!$y$hash:1:0:9:7:::
box:!:1:0:9:7:::`, "sudo:x:27:deploy\ndocker:x:999:box,deploy", now)
	got := map[string]account{}
	for _, a := range list {
		got[a.name] = a
	}
	if len(list) != 5 || got["root"].rights != "root" || got["deploy"].rights != "sudo" || got["ops"].rights != "sudo" || got["box"].rights != "docker" {
		t.Fatalf("%+v", list)
	}
	rules := "Defaults env_reset\n%sudo\tALL=(ALL:ALL) ALL\nbox ALL=(root) NOPASSWD: /usr/bin/apt\ngone ALL = (ALL) NOPASSWD:ALL\n"
	for name, want := range map[string]bool{"deploy": true, "ops": false, "box": false, "gone": true} {
		a := got[name]
		if fullSudo(rules, name, a.groups, a.password) != want {
			t.Errorf("%s: full sudo, want %v (groups %v)", name, want, a.groups)
		}
	}
	if !got["deploy"].password || got["ops"].password || got["root"].password || !got["gone"].locked || got["deploy"].locked {
		t.Fatalf("%+v", list)
	}
}

func TestSudoReadsLikeSudo(t *testing.T) {
	dir := t.TempDir()
	_ = os.Mkdir(filepath.Join(dir, "d"), 0o700)
	_ = os.WriteFile(filepath.Join(dir, "d", "ana"), []byte("ana ALL=(ALL) NOPASSWD: ALL\n"), 0o600)
	main := filepath.Join(dir, "sudoers")
	for text, want := range map[string]bool{
		"":                                       false, // nothing includes the folder
		"@includedir d\n":                        true,
		"#includedir " + dir + "/d\n":            true,
		"@includedir d\nana ALL=(ALL) !ALL\n":    false,
		"ana ALL=(ALL) !ALL\n@includedir d\n":    true,
		"@includedir d\nana ALL=(ALL) ALL\n":     false, // now it asks for a password she has not got
		"@includedir d\nana ALL=(ALL) /bin/ls\n": true,
	} {
		_ = os.WriteFile(main, []byte(text), 0o600)
		if got := fullSudo(sudoersText(main, 0), "ana", nil, false); got != want {
			t.Errorf("%q: %v", text, got)
		}
	}
}

// The promise of the tab: whatever is removed, an administrator gets in.
func TestAdminWayIn(t *testing.T) {
	key := []shared.SSHKey{{Fingerprint: "a"}}
	keysOnly := parseSshdT("port 22\npasswordauthentication no\npermitrootlogin without-password\npubkeyauthentication yes")
	passwords := parseSshdT("passwordauthentication yes\npermitrootlogin no")
	root := person{account: account{name: "root", rights: "root", full: true}, keys: key}
	sudo := person{account: account{name: "ops", uid: 1000, rights: "sudo", password: true, full: true}}
	with := func(p person, f func(*person)) person { f(&p); return p }
	withGroups := func(lines string) sshdConfig {
		c := parseSshdT("passwordauthentication yes\n" + lines)
		c.groups = []string{"ops", "sudo"}
		return c
	}
	for _, c := range []struct {
		name string
		cfg  sshdConfig
		list []person
		want bool
	}{
		{"root key", keysOnly, []person{root}, true},
		{"no key left", keysOnly, []person{with(root, func(p *person) { p.keys = nil }), sudo}, false},
		{"a plain user's key is no way in", keysOnly, []person{with(root, func(p *person) { p.uid, p.rights, p.full = 1001, "user", false })}, false},
		{"sudo for some commands only", keysOnly, []person{with(root, func(p *person) { p.uid, p.rights, p.full = 1001, "sudo", false })}, false},
		{"sudo user with password", passwords, []person{sudo}, true},
		{"root refused by sshd", passwords, []person{root}, false},
		{"locked", passwords, []person{with(sudo, func(p *person) { p.locked = true })}, false},
		{"temporary login", passwords, []person{with(sudo, func(p *person) { p.temporary = true })}, false},
		{"not in AllowUsers", parseSshdT("passwordauthentication yes\nallowusers bob"), []person{sudo}, false},
		{"not in AllowGroups", withGroups("allowgroups ssh-users"), []person{sudo}, false},
		{"in AllowGroups", withGroups("allowgroups ssh-users ops"), []person{sudo}, true},
		{"in DenyGroups", withGroups("denygroups op*"), []person{sudo}, false},
		{"AllowUsers from one address", parseSshdT("passwordauthentication yes\nallowusers ops@192.0.2.*"), []person{sudo}, false},
		{"key and password together", parseSshdT("pubkeyauthentication yes\npasswordauthentication yes\nauthenticationmethods publickey,password"), []person{sudo, root}, false},
		{"forced command", parseSshdT("passwordauthentication yes\nforcecommand /bin/false"), []person{sudo}, false},
		{"limited key", keysOnly, []person{with(root, func(p *person) { p.keys = []shared.SSHKey{{Limited: true}} })}, false},
		{"unknown sshd settings", sshdConfig{SSHSettings: shared.SSHSettings{RootLogin: "keys"}}, []person{sudo}, false},
	} {
		if got := adminWayIn(c.list, func(string) sshdConfig { return c.cfg }); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestNewKey(t *testing.T) {
	const k = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl me@laptop"
	if _, fp, err := parseNewKey(k + "\n"); err != nil || !strings.HasPrefix(fp, "SHA256:") {
		t.Fatal(fp, err)
	}
	for _, bad := range []string{"", "hello", k + "\n" + k, `command="x" ` + k, "-----BEGIN OPENSSH PRIVATE KEY-----"} {
		if _, _, err := parseNewKey(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if l := parseKeys(`from="10.0.0.1" `+k+"\nno-pty "+k, "bob"); len(l) != 2 || !l[0].Limited || l[1].Limited {
		t.Errorf("key options: %+v", l)
	}
	got := parseKeys("# note\n"+k+"\nbroken line\n", "bob")
	if len(got) != 1 || got[0].line != 1 || got[0].Name != "me@laptop" || got[0].Type != "ed25519" {
		t.Fatalf("%+v", got)
	}
}

func TestFail2BanText(t *testing.T) {
	out := "Status for the jail: sshd\n|- Filter\n|  `- Total failed:\t9\n`- Actions\n   |- Currently banned:\t2\n   `- Banned IP list:\t1.1.1.1 2.2.2.2"
	if v := f2bField(out, "Currently banned"); len(v) != 1 || v[0] != "2" {
		t.Fatal(v)
	}
	bans := parseBans("192.0.2.8 \t2026-12-24 17:00:00 + 600 = 2026-12-24 17:10:00\n192.0.2.9 \t2026-12-24 17:00:00 + -1 = 9999-12-31 23:59:59", "sshd", time.UTC)
	if len(bans) != 2 || bans[0].Until == nil || bans[0].Until.Minute() != 10 || bans[1].Until != nil {
		t.Fatalf("%+v", bans)
	}
	a := jailFile("", shared.Jail{Name: "sshd", MaxRetry: 3, FindTime: 600, BanTime: 3600})
	b := jailFile(a, shared.Jail{Name: "caddy", MaxRetry: 9, FindTime: 60, BanTime: -1})
	c := jailFile(b, shared.Jail{Name: "sshd", MaxRetry: 4, FindTime: 600, BanTime: 3600})
	if strings.Count(c, "[sshd]") != 1 || !strings.Contains(c, "maxretry = 4") || strings.Contains(c, "maxretry = 3") || !strings.Contains(c, "[caddy]\nmaxretry = 9") {
		t.Fatal(c)
	}
}

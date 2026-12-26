//go:build linux

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"beacle/shared"
)

// The panel's Security tab. Two promises hold for every change here: an
// administrator always keeps a way to sign in, and an address someone is
// signed in from is never banned.

var secMu sync.Mutex // one change, or one read of the logs, at a time

var secCache struct {
	at  time.Time
	val shared.SecurityOverview
}

func securityRoutes(cfg *Config, handle func(string, http.HandlerFunc)) {
	ok := map[string]bool{"ok": true}
	handle("GET /api/security", func(w http.ResponseWriter, r *http.Request) {
		secMu.Lock()
		defer secMu.Unlock()
		// Reading a day of SSH logs on an attacked server is real work.
		if time.Since(secCache.at) > 20*time.Second {
			secCache.val, secCache.at = securityOverview(), time.Now()
		}
		jsonOut(w, 200, secCache.val)
	})
	change := func(pattern string, f func(w http.ResponseWriter, r *http.Request) (any, error, bool)) {
		handle(pattern, func(w http.ResponseWriter, r *http.Request) {
			secMu.Lock()
			defer secMu.Unlock()
			if v, err, read := f(w, r); read {
				secCache.at = time.Time{}
				dbOut(w, v, err)
			}
		})
	}
	change("POST /api/security/bans", func(w http.ResponseWriter, r *http.Request) (any, error, bool) {
		b, read := dbRead[shared.Ban](w, r)
		return ok, lazyErr(read, func() error { return banAddress(b.Jail, b.Address) }), read
	})
	change("POST /api/security/bans/delete", func(w http.ResponseWriter, r *http.Request) (any, error, bool) {
		b, read := dbRead[shared.Ban](w, r)
		return ok, lazyErr(read, func() error { return unbanAddress(b.Jail, b.Address) }), read
	})
	change("POST /api/security/jails", func(w http.ResponseWriter, r *http.Request) (any, error, bool) {
		j, read := dbRead[shared.Jail](w, r)
		return ok, lazyErr(read, func() error { return setJail(j) }), read
	})
	change("POST /api/security/keys", func(w http.ResponseWriter, r *http.Request) (any, error, bool) {
		k, read := dbRead[struct{ User, Key string }](w, r)
		return ok, lazyErr(read, func() error { return addKey(k.User, k.Key) }), read
	})
	change("POST /api/security/keys/delete", func(w http.ResponseWriter, r *http.Request) (any, error, bool) {
		k, read := dbRead[shared.SSHKey](w, r)
		return ok, lazyErr(read, func() error { return removeKey(k.User, k.Fingerprint) }), read
	})
	change("POST /api/security/users", func(w http.ResponseWriter, r *http.Request) (any, error, bool) {
		u, read := dbRead[shared.NewSystemUser](w, r)
		if !read {
			return nil, nil, false
		}
		v, err := createUser(u)
		return v, err, true
	})
	change("POST /api/security/users/lock", func(w http.ResponseWriter, r *http.Request) (any, error, bool) {
		u, read := dbRead[shared.SystemUser](w, r)
		return ok, lazyErr(read, func() error { return lockUser(u.Name, u.Locked) }), read
	})
}

func lazyErr(run bool, f func() error) error {
	if !run {
		return nil
	}
	return f()
}

func securityOverview() shared.SecurityOverview {
	out := shared.SecurityOverview{SSH: sshSettings().SSHSettings, Fail2Ban: fail2ban()}
	out.Users, out.Keys = usersAndKeys()
	now := time.Now()
	events, err := sshLog(now)
	if err != nil {
		out.LogError = err.Error()
	}
	out.Logins, out.Failed, out.FailedTotal = summarizeSSH(events, now)
	out.FailedAddresses = len(out.Failed)
	banned := map[string]bool{}
	for _, b := range out.Fail2Ban.Bans {
		banned[b.Address] = true
	}
	if len(out.Failed) > 100 {
		out.Failed = out.Failed[:100]
	}
	for i := range out.Failed {
		out.Failed[i].Banned = banned[out.Failed[i].Address]
	}
	names := map[string]string{}
	for _, k := range out.Keys {
		names[k.User+k.Fingerprint] = k.Name
	}
	for i := range out.Logins {
		l := &out.Logins[i]
		l.KeyName = names[l.User+l.Fingerprint]
		// Newest first, so the first match is the last one that happened.
		for j := range out.Users {
			if u := &out.Users[j]; u.Name == l.User && u.LastLogin == nil {
				u.LastLogin = &l.At
			}
		}
		for j := range out.Keys {
			if k := &out.Keys[j]; k.User == l.User && k.Fingerprint == l.Fingerprint && k.LastUsed == nil {
				k.LastUsed = &l.At
			}
		}
	}
	if len(out.Logins) > 50 {
		out.Logins = out.Logins[:50]
	}
	return out
}

// --- the SSH log -----------------------------------------------------------------

type sshEvent struct {
	at          time.Time
	ok          bool // signed in; otherwise a refused attempt
	counted     bool // sshd said "Failed", so it counts by itself
	user, ip    string
	port        string
	method, key string
}

var (
	// The names are whatever the other side sent, spaces and "from" included,
	// so every pattern is held to the end of the line: the last address on it
	// is the one sshd wrote.
	// An account that signed in exists, so its name has no spaces.
	sshOKRe     = regexp.MustCompile(`^Accepted (\S+) for (\S+) from (\S+) port (\d+)(?: ssh2)?(?:: \S+ (SHA256:\S+))?.*$`)
	sshFailRe   = regexp.MustCompile(`^Failed (\S+) for (?:invalid user )?(.*) from (\S+) port (\d+)(?: ssh2)?(?:: .*)?$`)
	sshGoneRe   = regexp.MustCompile(`^(?:Connection (?:closed|reset) by|Disconnected from) (?:authenticating|invalid) user (.*) (\S+) port (\d+)(?: \[preauth\])?$`)
	sshNoUserRe = regexp.MustCompile(`^Invalid user (.*) from (\S+) port (\d+)$`)
	sshPortRe   = regexp.MustCompile(` port \d+`)
)

func parseSSHLine(msg string) (sshEvent, bool) {
	var e sshEvent
	if m := sshOKRe.FindStringSubmatch(msg); m != nil {
		e = sshEvent{ok: true, method: m[1], user: m[2], ip: m[3], port: m[4], key: m[5]}
	} else if m := sshFailRe.FindStringSubmatch(msg); m != nil {
		e = sshEvent{counted: true, method: m[1], user: m[2], ip: m[3], port: m[4]}
	} else if m := sshGoneRe.FindStringSubmatch(msg); m != nil {
		e = sshEvent{user: m[1], ip: m[2], port: m[3]}
	} else if m := sshNoUserRe.FindStringSubmatch(msg); m != nil {
		e = sshEvent{user: m[1], ip: m[2], port: m[3]}
	} else {
		return e, false
	}
	a, err := netip.ParseAddr(e.ip)
	e.ip = a.Unmap().String()
	// On a refused attempt a user name or a certificate's ID can hold an
	// address of the sender's choosing, before or after the real one. Then no
	// address is named.
	if !e.ok && len(sshPortRe.FindAllString(msg, 2)) > 1 {
		e.ip = ""
	}
	return e, err == nil
}

// sshLog reads a day of everything sshd said and 30 days of logins, from the
// journal or, without one, from the log file.
func sshLog(now time.Time) ([]sshEvent, error) {
	if _, err := exec.LookPath("journalctl"); err == nil {
		day, err := journalSSH("--since", "-24h")
		if err == nil {
			// Only the older part, so nothing counts twice. Without grep
			// support in journalctl there is just the one day.
			older, _ := journalSSH("--since", "-30d", "--until", "-24h", "-g", "^Accepted ")
			if all := append(older, day...); len(all) > 0 {
				return all, nil
			}
		}
	}
	for _, f := range []string{"/var/log/auth.log", "/var/log/secure"} {
		if ev, err := fileSSH(f, now); err == nil {
			return ev, nil
		}
	}
	if _, err := exec.LookPath("journalctl"); err == nil {
		return nil, nil // a journal with nothing in it yet
	}
	return nil, errors.New("there is no SSH log on this server (journal, /var/log/auth.log or /var/log/secure)")
}

func journalSSH(args ...string) ([]sshEvent, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// _COMM and _UID are set by the journal itself; a tag anyone can fake.
	cmd := exec.CommandContext(ctx, "journalctl", append([]string{"-q", "--no-pager", "-o", "short-unix",
		"_UID=0", "_COMM=sshd", "_COMM=sshd-session", "_COMM=sshd-auth"}, args...)...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	var out []sshEvent
	sc := bufio.NewScanner(pipe)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		stamp, rest, _ := strings.Cut(sc.Text(), " ")
		_, msg, found := strings.Cut(rest, "]: ")
		if !found {
			continue
		}
		if e, ok := parseSSHLine(msg); ok {
			secs, _ := strconv.ParseFloat(stamp, 64)
			e.at = time.UnixMicro(int64(secs * 1e6)).UTC()
			out = append(out, e)
		}
	}
	_, _ = io.Copy(io.Discard, pipe)
	return out, cmd.Wait()
}

func fileSSH(file string, now time.Time) ([]sshEvent, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// shortcut: only the last 16 MB, so on a heavily attacked server the
	// day may be cut; read rotated files too if that ever matters.
	if st, err := f.Stat(); err == nil && st.Size() > 16<<20 {
		_, _ = f.Seek(-16<<20, io.SeekEnd)
	}
	var out []sshEvent
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		if e, ok := parseSyslogSSH(sc.Text(), now); ok && now.Sub(e.at) < 30*24*time.Hour {
			out = append(out, e)
		}
	}
	return out, sc.Err()
}

// parseSyslogSSH reads "2026-12-24T17:00:00+01:00 host sshd[1]: …" and the
// older "Dec 24 17:00:00 host sshd[1]: …", which leaves the year out.
func parseSyslogSSH(line string, now time.Time) (sshEvent, bool) {
	head, msg, found := strings.Cut(line, "]: ")
	f := strings.Fields(head)
	if !found || len(f) < 3 || !strings.HasPrefix(f[len(f)-1], "sshd") {
		return sshEvent{}, false
	}
	at, err := time.Parse(time.RFC3339Nano, f[0])
	if err != nil {
		if len(f) != 5 {
			return sshEvent{}, false
		}
		at, err = time.ParseInLocation("2006 Jan 2 15:04:05", fmt.Sprintf("%d %s %s %s", now.Year(), f[0], f[1], f[2]), now.Location())
		if err != nil {
			return sshEvent{}, false
		}
		if at.After(now.Add(24 * time.Hour)) {
			at = at.AddDate(-1, 0, 0)
		}
	} else if len(f) != 3 {
		return sshEvent{}, false
	}
	e, ok := parseSSHLine(msg)
	e.at = at.UTC()
	return e, ok
}

// summarizeSSH turns log lines into logins (newest first) and the last day's
// failures by address (most first).
func summarizeSSH(events []sshEvent, now time.Time) (logins []shared.SSHLogin, failed []shared.SSHFailures, total int) {
	logins, failed = []shared.SSHLogin{}, []shared.SSHFailures{}
	sort.SliceStable(events, func(i, j int) bool { return events[i].at.Before(events[j].at) })
	from := map[string]map[string]bool{} // user -> addresses seen so far
	type address struct {
		conns map[string]int // by client port: how many "Failed" lines
		users map[string]int
		last  time.Time
	}
	bad := map[string]*address{}
	for _, e := range events {
		if e.ok {
			seen := from[e.user]
			if seen == nil {
				seen = map[string]bool{}
				from[e.user] = seen
			}
			logins = append(logins, shared.SSHLogin{User: e.user, Address: e.ip, Method: e.method, Fingerprint: e.key,
				At: e.at, NewAddress: len(seen) > 0 && !seen[e.ip]})
			seen[e.ip] = true
			continue
		}
		if now.Sub(e.at) > 24*time.Hour {
			continue
		}
		a := bad[e.ip]
		if a == nil {
			a = &address{conns: map[string]int{}, users: map[string]int{}}
			bad[e.ip] = a
		}
		// One connection leaves several lines. It counts as often as sshd
		// said "Failed", or once when it only gave up.
		a.conns[e.port] += 0
		if e.counted {
			a.conns[e.port]++
		}
		if e.user != "" {
			a.users[e.user]++
		}
		a.last = e.at
	}
	for ip, a := range bad {
		f := shared.SSHFailures{Address: ip, Last: a.last, Users: []string{}}
		for _, n := range a.conns {
			f.Attempts += max(n, 1)
		}
		for u := range a.users {
			f.Users = append(f.Users, u)
		}
		sort.Slice(f.Users, func(i, j int) bool {
			x, y := f.Users[i], f.Users[j]
			if a.users[x] != a.users[y] {
				return a.users[x] > a.users[y]
			}
			return x < y
		})
		if len(f.Users) > 5 {
			f.Users, f.MoreUser = f.Users[:5], len(f.Users)-5
		}
		for i, u := range f.Users {
			if len(u) > 40 {
				f.Users[i] = strings.ToValidUTF8(u[:40], "") + "…"
			}
		}
		total += f.Attempts
		// An empty address is the attempts whose real one cannot be told.
		failed = append(failed, f)
	}
	sort.Slice(failed, func(i, j int) bool {
		if failed[i].Attempts != failed[j].Attempts {
			return failed[i].Attempts > failed[j].Attempts
		}
		return failed[i].Address < failed[j].Address
	})
	slices.Reverse(logins)
	return logins, failed, total
}

// --- sshd's settings -------------------------------------------------------------

type sshdConfig struct {
	shared.SSHSettings
	keysOff    bool
	keyFiles   []string
	allowUsers []string
	denyUsers  []string

	allowGroups []string
	denyGroups  []string
	groups      []string // of the account this was asked for
	methods     []string // AuthenticationMethods; each entry is enough
	forced      bool     // ForceCommand: no shell
}

func sshSettings() sshdConfig {
	sshd := findSshd()
	if sshd == "" {
		return sshdConfig{}
	}
	out, err := runCmd(15*time.Second, sshd, "-T")
	if err != nil {
		// Assume the strictest: no guard may count on a password login.
		return sshdConfig{SSHSettings: shared.SSHSettings{Installed: true, Error: cmdError(out, err), RootLogin: "keys", Port: 22}}
	}
	return parseSshdT(out)
}

// forUser is what sshd says for one account, Match blocks included, when it
// signs in from somewhere on the internet.
func (c sshdConfig) forUser(name string) sshdConfig {
	out, err := runCmd(15*time.Second, findSshd(), "-T", "-C",
		"user="+name+",host=example.com,addr=203.0.113.1,laddr=203.0.113.2,lport="+strconv.Itoa(c.Port))
	if err != nil {
		return sshdConfig{denyUsers: []string{"*"}} // no guard may count on it
	}
	u := parseSshdT(out)
	// The keys were read from the files everyone else uses.
	u.keysOff = u.keysOff || !slices.Equal(u.keyFiles, c.keyFiles)
	if groups, err := runCmd(15*time.Second, "id", "-Gn", "--", name); err == nil {
		u.groups = strings.Fields(groups)
	}
	return u
}

func parseSshdT(out string) sshdConfig {
	c := sshdConfig{SSHSettings: shared.SSHSettings{Installed: true, RootLogin: "keys", Port: 22}}
	gotPort := false
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		switch strings.ToLower(f[0]) {
		case "port":
			if p, err := strconv.Atoi(f[1]); err == nil && !gotPort {
				c.Port, gotPort = p, true
			}
		case "passwordauthentication", "kbdinteractiveauthentication", "challengeresponseauthentication":
			c.Password = c.Password || f[1] == "yes"
		case "pubkeyauthentication":
			c.keysOff = f[1] == "no"
		case "permitrootlogin":
			switch f[1] {
			case "yes", "no":
				c.RootLogin = f[1]
			}
		case "authorizedkeysfile":
			c.keyFiles = f[1:]
		case "allowusers":
			c.allowUsers = append(c.allowUsers, f[1:]...)
		case "denyusers":
			c.denyUsers = append(c.denyUsers, f[1:]...)
		case "authenticationmethods":
			if f[1] != "any" {
				c.methods = f[1:]
			}
		case "forcecommand":
			c.forced = f[1] != "none"
		case "allowgroups":
			c.allowGroups = append(c.allowGroups, f[1:]...)
		case "denygroups":
			c.denyGroups = append(c.denyGroups, f[1:]...)
		}
	}
	return c
}

// lets reports whether the Allow and Deny lists leave this account in.
func (c sshdConfig) lets(name string) bool {
	// user@host counts only when it keeps someone out: whether an
	// administrator can come from that host is not known.
	match := func(list []string, anyHost bool, names ...string) bool {
		return slices.ContainsFunc(list, func(p string) bool {
			p, host, _ := strings.Cut(p, "@")
			if !anyHost && host != "" && host != "*" {
				return false
			}
			return slices.ContainsFunc(names, func(n string) bool { ok, _ := path.Match(p, n); return ok })
		})
	}
	return !c.forced && !match(c.denyUsers, true, name) && !match(c.denyGroups, true, c.groups...) &&
		(len(c.allowUsers) == 0 || match(c.allowUsers, false, name)) &&
		(len(c.allowGroups) == 0 || match(c.allowGroups, false, c.groups...))
}

// --- accounts and keys -----------------------------------------------------------

type account struct {
	name, home string
	uid, gid   int
	password   bool
	locked     bool
	rights     string
	temporary  bool
	groups     []string
	full       bool // can become root for anything
}

func accounts() []account {
	passwd, _ := os.ReadFile("/etc/passwd")
	shadow, _ := os.ReadFile("/etc/shadow")
	group, _ := os.ReadFile("/etc/group")
	list := parseAccounts(string(passwd), string(shadow), string(group), time.Now())
	rules := sudoersText("/etc/sudoers", 0)
	for i := range list {
		a := &list[i]
		a.full = a.uid == 0 || fullSudo(rules, a.name, a.groups, a.password)
	}
	sudoers := sudoersUsers(rules)
	for i := range list {
		if a := &list[i]; a.rights != "root" && sudoers[a.name] {
			a.rights = "sudo"
		}
	}
	return list
}

// parseAccounts lists the accounts with a shell to sign in to.
func parseAccounts(passwd, shadow, group string, now time.Time) []account {
	type secret struct{ password, locked bool }
	secrets := map[string]secret{}
	for _, l := range strings.Split(shadow, "\n") {
		f := strings.Split(l, ":")
		if len(f) < 8 {
			continue
		}
		s := secret{password: f[1] != "" && !strings.HasPrefix(f[1], "!") && !strings.HasPrefix(f[1], "*")}
		if days, err := strconv.ParseInt(f[7], 10, 64); err == nil && days*86400 <= now.Unix() {
			s.locked = true
		}
		secrets[f[0]] = s
	}
	groups := map[string]string{} // user -> strongest right a group gives
	gids := map[string]string{}
	named, member := map[string]string{}, map[string][]string{} // gid -> group, user -> groups
	for _, l := range strings.Split(group, "\n") {
		f := strings.Split(l, ":")
		if len(f) < 4 {
			continue
		}
		named[f[2]] = f[0]
		for _, u := range strings.Split(f[3], ",") {
			member[u] = append(member[u], f[0])
		}
		right := map[string]string{"sudo": "sudo", "wheel": "sudo", "admin": "sudo", "docker": "docker"}[f[0]]
		if right == "" {
			continue
		}
		gids[f[2]] = right
		for _, u := range strings.Split(f[3], ",") {
			if groups[u] != "sudo" {
				groups[u] = right
			}
		}
	}
	var out []account
	for _, l := range strings.Split(passwd, "\n") {
		f := strings.Split(l, ":")
		if len(f) != 7 {
			continue
		}
		switch path.Base(f[6]) {
		case "nologin", "false", "sync", "halt", "shutdown", "git-shell", "":
			continue
		}
		uid, err1 := strconv.Atoi(f[2])
		gid, err2 := strconv.Atoi(f[3])
		if err1 != nil || err2 != nil {
			continue
		}
		a := account{name: f[0], home: f[5], uid: uid, gid: gid, password: secrets[f[0]].password, locked: secrets[f[0]].locked,
			temporary: tempLoginNameRe.MatchString(f[0]) && f[4] == tempLoginMarker,
			groups:    member[f[0]]}
		if g := named[f[3]]; g != "" && !slices.Contains(a.groups, g) {
			a.groups = append(slices.Clone(a.groups), g)
		}
		switch {
		case uid == 0:
			a.rights = "root"
		case groups[a.name] == "sudo" || gids[f[3]] == "sudo":
			a.rights = "sudo"
		case groups[a.name] != "" || gids[f[3]] != "":
			a.rights = "docker"
		default:
			a.rights = "user"
		}
		out = append(out, a)
	}
	return out
}

var sudoIncludeRe = regexp.MustCompile(`^\s*[@#]include(dir)?\s+(\S+)\s*$`)

// sudoersText is what sudo reads, in the order it reads it: an included file
// stands where the line naming it is, and one nothing includes does not count.
// Like sudo it skips files in an included folder with a dot in the name or a
// trailing "~".
func sudoersText(file string, depth int) string {
	b, _ := os.ReadFile(file)
	var out strings.Builder
	for _, l := range strings.Split(string(b), "\n") {
		m := sudoIncludeRe.FindStringSubmatch(l)
		if m == nil || depth > 8 {
			out.WriteString(l + "\n")
			continue
		}
		target := m[2]
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(file), target)
		}
		files := []string{target}
		if m[1] != "" {
			files, _ = filepath.Glob(target + "/*")
			files = slices.DeleteFunc(files, func(f string) bool {
				return strings.Contains(filepath.Base(f), ".") || strings.HasSuffix(f, "~")
			})
		}
		for _, f := range files {
			out.WriteString(sudoersText(f, depth+1))
		}
	}
	return out.String()
}

// sudoersUsers finds accounts named in a sudoers file themselves.
func sudoersUsers(rules string) map[string]bool {
	out := map[string]bool{}
	for _, l := range strings.Split(rules, "\n") {
		if f := strings.Fields(l); len(f) >= 2 && strings.Contains(l, "=") && f[0] != "Defaults" {
			out[f[0]] = true
		}
	}
	return out
}

// sudoCommentRe is a comment after a rule; "#1000" is a user id, not one.
var sudoCommentRe = regexp.MustCompile(`\s#(?:\D.*)?$`)

var fullSudoRe = regexp.MustCompile(`^\s*(\S+)\s+ALL\s*=\s*(?:\(\s*(?:ALL|root)\s*(?::\s*ALL\s*)?\)\s*)?((?:(?:NOPASSWD|PASSWD|SETENV):\s*)*)ALL\s*$`)

// fullSudo reports whether the account can become root for anything. Aliases,
// lists of commands, and a password the account does not have count as no:
// the guard that keeps a way in would rather refuse. Like sudo, a later line
// beats an earlier one.
func fullSudo(rules, name string, groups []string, password bool) bool {
	full := false
	for _, l := range strings.Split(rules, "\n") {
		l = sudoCommentRe.ReplaceAllString(l, "")
		f := strings.Fields(l)
		if len(f) < 2 || !strings.Contains(l, "=") {
			continue
		}
		group, isGroup := strings.CutPrefix(f[0], "%")
		if f[0] != "ALL" && f[0] != name && !(isGroup && slices.Contains(groups, group)) {
			continue
		}
		if m := fullSudoRe.FindStringSubmatch(l); m != nil && f[0] != "ALL" {
			full = password || strings.Contains(m[2], "NOPASSWD")
		} else if strings.Contains(l, "!") {
			full = false // something is taken away again
		}
	}
	return full
}

// asUser runs a command with the account's own rights. Its home belongs to
// it, and root following a link planted there could read or replace any file.
func (a account) asUser(stdin string, argv ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=" + a.home, "LC_ALL=C"}
	cmd.Dir = "/"
	cmd.Stdin = strings.NewReader(stdin)
	if a.uid != os.Geteuid() {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(a.uid), Gid: uint32(a.gid)}}
	}
	out, err := cmd.Output()
	var ee *exec.ExitError
	if errors.As(err, &ee) && len(ee.Stderr) > 0 {
		err = errors.New(strings.TrimSpace(string(ee.Stderr)))
	}
	return out, err
}

func (a account) keyFiles(c sshdConfig) []string {
	files := c.keyFiles
	if len(files) == 0 {
		files = []string{".ssh/authorized_keys"}
	}
	var out []string
	for _, f := range files {
		if f == "none" {
			continue
		}
		f = strings.NewReplacer("%h", a.home, "%u", a.name, "%U", strconv.Itoa(a.uid), "%%", "%").Replace(f)
		if !filepath.IsAbs(f) {
			f = filepath.Join(a.home, f)
		}
		out = append(out, f)
	}
	return out
}

func (a account) readKeys(file string) string {
	b, _ := a.asUser("", "head", "-c", "1048576", "--", file)
	return string(b)
}

const writeKeysScript = `umask 077
f=$(readlink -f -- "$1") || f=$1
d=$(dirname -- "$f")
mkdir -p -- "$d" && t=$(mktemp "$d/.beacle.XXXXXX") || exit 1
if cat >"$t" && mv -f -- "$t" "$f"; then exit 0; fi
rm -f -- "$t"
exit 1`

func (a account) writeKeys(file, content string) error {
	_, err := a.asUser(content, "sh", "-c", writeKeysScript, "sh", file)
	return err
}

type keyLine struct {
	shared.SSHKey
	line int
}

func parseKeys(content, user string) []keyLine {
	var out []keyLine
	for i, l := range strings.Split(content, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || l[0] == '#' {
			continue
		}
		pub, comment, options, _, err := ssh.ParseAuthorizedKey([]byte(l))
		if err != nil {
			continue
		}
		out = append(out, keyLine{line: i, SSHKey: shared.SSHKey{
			User: user, Name: comment, Type: keyType(pub), Fingerprint: ssh.FingerprintSHA256(pub),
			Limited: slices.ContainsFunc(options, func(o string) bool {
				o, _, _ = strings.Cut(strings.ToLower(o), "=")
				return slices.Contains([]string{"from", "command", "expiry-time", "cert-authority"}, o)
			})}})
	}
	return out
}

func keyType(pub ssh.PublicKey) string {
	t := strings.TrimPrefix(strings.TrimPrefix(pub.Type(), "sk-"), "ssh-")
	t = strings.TrimSuffix(strings.TrimPrefix(t, "ecdsa-sha2-"), "@openssh.com")
	if ck, ok := pub.(ssh.CryptoPublicKey); ok && t == "rsa" {
		if r, ok := ck.CryptoPublicKey().(interface{ Size() int }); ok {
			t += " " + strconv.Itoa(r.Size()*8)
		}
	}
	return t
}

// person is an account with the keys that open it.
type person struct {
	account
	keys []shared.SSHKey
}

func people(c sshdConfig) []person {
	var out []person
	for _, a := range accounts() {
		p := person{account: a}
		for _, f := range a.keyFiles(c) {
			for _, k := range parseKeys(a.readKeys(f), a.name) {
				if !slices.ContainsFunc(p.keys, func(o shared.SSHKey) bool { return o.Fingerprint == k.Fingerprint }) {
					p.keys = append(p.keys, k.SSHKey)
				}
			}
		}
		out = append(out, p)
	}
	return out
}

func usersAndKeys() ([]shared.SystemUser, []shared.SSHKey) {
	users, keys := []shared.SystemUser{}, []shared.SSHKey{}
	for _, p := range people(sshSettings()) {
		// Service accounts with a shell but nothing to sign in with.
		if p.uid != 0 && p.uid < 1000 && len(p.keys) == 0 && !p.password {
			continue
		}
		users = append(users, shared.SystemUser{Name: p.name, Rights: p.rights, Keys: len(p.keys),
			Password: p.password, Locked: p.locked, Temporary: p.temporary})
		keys = append(keys, p.keys...)
	}
	return users, keys
}

// adminWayIn reports whether an administrator could still sign in over SSH.
// of gives sshd's settings for one account.
func adminWayIn(list []person, of func(name string) sshdConfig) bool {
	return slices.ContainsFunc(list, func(p person) bool {
		if p.locked || p.temporary || !p.full {
			return false
		}
		c := of(p.name)
		if !c.lets(p.name) {
			return false
		}
		if p.uid == 0 && c.RootLogin == "no" {
			return false
		}
		alone := func(methods ...string) bool {
			return len(c.methods) == 0 || slices.ContainsFunc(methods, func(m string) bool { return slices.Contains(c.methods, m) })
		}
		if !c.keysOff && alone("publickey") && slices.ContainsFunc(p.keys, func(k shared.SSHKey) bool { return !k.Limited }) {
			return true
		}
		return p.password && c.Password && alone("password", "keyboard-interactive") && (p.uid != 0 || c.RootLogin == "yes")
	})
}

var errLastWayIn = errors.New("this is the last way for an administrator to sign in over SSH, so Beacle keeps it. Add another key first")

func findPerson(list []person, name string) (int, error) {
	i := slices.IndexFunc(list, func(p person) bool { return p.name == name })
	if i < 0 {
		return i, fmt.Errorf("there is no user %q that can sign in", name)
	}
	return i, nil
}

// parseNewKey takes one public key, as in a .pub file.
func parseNewKey(s string) (line, fingerprint string, err error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "PRIVATE KEY") {
		return "", "", errors.New("that is a private key. Paste the public one, from the file ending in .pub")
	}
	if strings.ContainsAny(s, "\r\n") {
		return "", "", errors.New("one key at a time, please")
	}
	pub, _, opts, _, err := ssh.ParseAuthorizedKey([]byte(s))
	if err != nil {
		return "", "", errors.New("that is not a public SSH key. It starts with ssh-ed25519, ssh-rsa or ecdsa")
	}
	if len(opts) > 0 {
		return "", "", errors.New("keys with options in front are not supported here")
	}
	return s, ssh.FingerprintSHA256(pub), nil
}

func addKey(name, key string) error {
	line, fp, err := parseNewKey(key)
	if err != nil {
		return err
	}
	c := sshSettings()
	list := people(c)
	i, err := findPerson(list, name)
	if err != nil {
		return err
	}
	p := list[i]
	if slices.ContainsFunc(p.keys, func(k shared.SSHKey) bool { return k.Fingerprint == fp }) {
		return fmt.Errorf("%s already has this key", name)
	}
	files := p.keyFiles(c)
	if len(files) == 0 {
		return errors.New("sshd is set not to read authorized_keys files")
	}
	content := p.readKeys(files[0])
	if content != "" && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	return p.writeKeys(files[0], content+line+"\n")
}

func removeKey(name, fingerprint string) error {
	c := sshSettings()
	list := people(c)
	i, err := findPerson(list, name)
	if err != nil {
		return err
	}
	p := &list[i]
	before := len(p.keys)
	p.keys = slices.DeleteFunc(p.keys, func(k shared.SSHKey) bool { return k.Fingerprint == fingerprint })
	if len(p.keys) == before {
		return fmt.Errorf("%s does not have this key any more", name)
	}
	if !adminWayIn(list, c.forUser) {
		return errLastWayIn
	}
	for _, f := range p.keyFiles(c) {
		content := p.readKeys(f)
		lines := strings.Split(content, "\n")
		drop := map[int]bool{}
		for _, k := range parseKeys(content, name) {
			drop[k.line] = k.Fingerprint == fingerprint
		}
		var keep []string
		for n, l := range lines {
			if !drop[n] {
				keep = append(keep, l)
			}
		}
		if len(keep) != len(lines) {
			if err := p.writeKeys(f, strings.Join(keep, "\n")); err != nil {
				return err
			}
		}
	}
	return nil
}

func lockUser(name string, lock bool) error {
	c := sshSettings()
	list := people(c)
	i, err := findPerson(list, name)
	if err != nil {
		return err
	}
	if list[i].uid == 0 {
		return errors.New("root is never locked: system jobs run as root")
	}
	expire := ""
	if lock {
		list[i].locked = true
		if !adminWayIn(list, c.forUser) {
			return errLastWayIn
		}
		// An expired account refuses keys too; a locked password does not.
		expire = "1"
	}
	if out, err := runCmd(15*time.Second, "usermod", "-e", expire, name); err != nil {
		return errors.New(cmdError(out, err))
	}
	return nil
}

var newUserRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,30}$`)

func createUser(req shared.NewSystemUser) (shared.SystemUserCreated, error) {
	var none shared.SystemUserCreated
	if !newUserRe.MatchString(req.Name) || strings.HasPrefix(req.Name, tempLoginPrefix) {
		return none, errors.New("a user name is up to 31 small letters, digits, - and _, and starts with a letter")
	}
	if _, err := user.Lookup(req.Name); err == nil {
		return none, fmt.Errorf("there already is a user %s", req.Name)
	}
	c := sshSettings()
	if strings.TrimSpace(req.Key) == "" {
		if !c.Password {
			return none, errors.New("this server takes no password logins, so the user needs an SSH key")
		}
	} else if _, _, err := parseNewKey(req.Key); err != nil {
		return none, err
	}
	admins := ""
	if req.Sudo {
		for _, g := range []string{"sudo", "wheel"} {
			if _, err := user.LookupGroup(g); err == nil {
				admins = g
				break
			}
		}
		if admins == "" {
			return none, errors.New("this server has no sudo or wheel group")
		}
	}
	args := []string{"-m", "-s", "/bin/bash"}
	if admins != "" {
		args = append(args, "-G", admins)
	}
	if out, err := runCmd(30*time.Second, "useradd", append(args, req.Name)...); err != nil {
		return none, errors.New(cmdError(out, err))
	}
	made := shared.SystemUserCreated{User: req.Name}
	err := func() error {
		// sudo asks for a password, so an administrator needs one even on a
		// server that takes only keys.
		if c.Password || req.Sudo {
			made.Password = randomPassword(20)
			cmd := exec.Command("chpasswd")
			cmd.Stdin = strings.NewReader(req.Name + ":" + made.Password + "\n")
			if out, err := cmd.CombinedOutput(); err != nil {
				return errors.New(cmdError(string(out), err))
			}
		}
		if strings.TrimSpace(req.Key) != "" {
			return addKey(req.Name, req.Key)
		}
		return nil
	}()
	if err != nil {
		_, _ = runCmd(30*time.Second, "userdel", "-r", req.Name)
		return none, err
	}
	return made, nil
}

// --- Fail2Ban --------------------------------------------------------------------

const f2bDropIn = "/etc/fail2ban/jail.d/zz-beacle.local"

var jailNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

func f2b(args ...string) (string, error) {
	out, err := runCmd(15*time.Second, "fail2ban-client", args...)
	if err != nil {
		return "", errors.New(cmdError(out, err))
	}
	return strings.TrimSpace(out), nil
}

func fail2ban() shared.Fail2Ban {
	st := shared.Fail2Ban{Jails: []shared.Jail{}, Bans: []shared.Ban{}}
	if _, err := exec.LookPath("fail2ban-client"); err != nil {
		return st
	}
	st.Installed = true
	status, err := f2b("status")
	if err != nil {
		st.Error = err.Error()
		return st
	}
	st.Running = true
	if v, err := f2b("version"); err == nil {
		st.Version = v
	}
	for _, name := range f2bField(status, "Jail list") {
		j := shared.Jail{Name: name}
		if s, err := f2b("status", name); err == nil {
			j.Banned, _ = strconv.Atoi(strings.Join(f2bField(s, "Currently banned"), ""))
			j.Total, _ = strconv.Atoi(strings.Join(f2bField(s, "Total banned"), ""))
		}
		for what, to := range map[string]*int{"maxretry": &j.MaxRetry, "findtime": &j.FindTime, "bantime": &j.BanTime} {
			if v, err := f2b("get", name, what); err == nil {
				*to, _ = strconv.Atoi(v)
			}
		}
		if err := banTool(name); err != nil && st.Error == "" {
			st.Error = err.Error()
		}
		st.Jails = append(st.Jails, j)
		if v, err := f2b("get", name, "banip", "--with-time"); err == nil {
			st.Bans = append(st.Bans, parseBans(v, name, time.Local)...)
		}
	}
	return st
}

// banTool catches a Fail2Ban that lists bans but blocks nobody, because the
// program its action calls is not installed.
func banTool(jail string) error {
	out, _ := f2b("get", jail, "actions")
	_, names, _ := strings.Cut(out, "\n")
	for _, a := range strings.FieldsFunc(names, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		for prefix, tool := range map[string]string{"nftables": "nft", "iptables": "iptables", "ufw": "ufw", "firewallcmd": "firewall-cmd"} {
			if _, err := exec.LookPath(tool); err != nil && strings.HasPrefix(a, prefix) {
				return fmt.Errorf("Fail2Ban bans with %s, but %s is not installed here, so its bans do nothing", a, tool)
			}
		}
	}
	return nil
}

// f2bField reads "|- Name:	a, b" out of fail2ban-client's status tree.
func f2bField(out, name string) []string {
	for _, l := range strings.Split(out, "\n") {
		if _, v, ok := strings.Cut(l, name+":"); ok {
			return strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
		}
	}
	return nil
}

// parseBans reads "1.2.3.4 	2026-12-24 17:00:00 + 600 = 2026-12-24 17:10:00".
func parseBans(out, jail string, loc *time.Location) []shared.Ban {
	var list []shared.Ban
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		b := shared.Ban{Address: f[0], Jail: jail}
		if _, until, ok := strings.Cut(l, "= "); ok {
			if t, err := time.ParseInLocation("2006-01-02 15:04:05", strings.TrimSpace(until), loc); err == nil && t.Year() < 9999 {
				t = t.UTC()
				b.Until = &t
			}
		}
		list = append(list, b)
	}
	return list
}

func knownJail(name string) error {
	if !jailNameRe.MatchString(name) {
		return fmt.Errorf("bad name %q", name)
	}
	status, err := f2b("status")
	if err != nil {
		return err
	}
	if !slices.Contains(f2bField(status, "Jail list"), name) {
		return fmt.Errorf("Fail2Ban has no %q", name)
	}
	return nil
}

func cleanAddress(s string) (string, error) {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		return a.Unmap().String(), nil
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked().String(), nil
	}
	return "", fmt.Errorf("%q is not an address", s)
}

func banAddress(jail, address string) error {
	address, err := cleanAddress(address)
	if err != nil {
		return err
	}
	if err := knownJail(jail); err != nil {
		return err
	}
	if err := guardAddress(address); err != nil {
		return err
	}
	if err := banTool(jail); err != nil {
		return err
	}
	_, err = f2b("set", jail, "banip", address)
	return err
}

func unbanAddress(jail, address string) error {
	address, err := cleanAddress(address)
	if err != nil {
		return err
	}
	if err := knownJail(jail); err != nil {
		return err
	}
	_, err = f2b("set", jail, "unbanip", address)
	return err
}

// setJail changes a jail's rule for good: in a file of ours that Fail2Ban
// reads last, then a reload of that jail. Bans stay.
func setJail(j shared.Jail) error {
	if j.MaxRetry < 1 || j.MaxRetry > 1000 || j.FindTime < 10 || j.FindTime > 366*86400 ||
		(j.BanTime != -1 && (j.BanTime < 10 || j.BanTime > 10*366*86400)) {
		return errors.New("those numbers make no sense for a ban rule")
	}
	if err := knownJail(j.Name); err != nil {
		return err
	}
	old, readErr := os.ReadFile(f2bDropIn)
	if readErr != nil && !os.IsNotExist(readErr) {
		return readErr
	}
	if err := os.WriteFile(f2bDropIn, []byte(jailFile(string(old), j)), 0o644); err != nil {
		return err
	}
	_, err := f2b("reload", j.Name)
	if err != nil {
		// Back to the file Fail2Ban was happy with.
		if readErr != nil {
			_ = os.Remove(f2bDropIn)
		} else {
			_ = os.WriteFile(f2bDropIn, old, 0o644)
		}
		_, _ = f2b("reload", j.Name)
	}
	return err
}

// jailFile puts j's section into the drop-in, replacing the one before.
func jailFile(old string, j shared.Jail) string {
	const head = "# Written by the Beacle agent: ban rules changed in the panel.\n"
	var b strings.Builder
	b.WriteString(head)
	skip := false
	for _, l := range strings.SplitAfter(strings.TrimPrefix(old, head), "\n") {
		if strings.HasPrefix(l, "[") {
			skip = strings.TrimSpace(l) == "["+j.Name+"]"
		}
		if !skip {
			b.WriteString(l)
		}
	}
	fmt.Fprintf(&b, "[%s]\nmaxretry = %d\nfindtime = %d\nbantime = %d\n", j.Name, j.MaxRetry, j.FindTime, j.BanTime)
	return b.String()
}

package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"beacle/shared"
	"gopkg.in/yaml.v3"
)

// Edit only an existing endpoint. Never send the full configuration (which
// can contain passwords and private keys) to the panel.
type targetAdapter struct {
	provider shared.ProxyProviderKind
	dir      string
	mu       sync.Mutex
}

func (a *targetAdapter) Kind() shared.ProxyProviderKind { return a.provider }

func (a *targetAdapter) paths() []string {
	var paths []string
	patterns := map[string][]string{
		"haproxy": {"haproxy.cfg"},
		"traefik": {"dynamic.yml", "dynamic.yaml", "dynamic/*.yml", "dynamic/*.yaml", "conf.d/*.yml", "conf.d/*.yaml"},
		"envoy":   {"envoy.yaml", "envoy.yml"},
	}
	for _, p := range patterns[string(a.provider)] {
		files, _ := filepath.Glob(filepath.Join(a.dir, p))
		paths = append(paths, files...)
	}
	return paths
}

func (a *targetAdapter) running() bool {
	files, _ := filepath.Glob("/proc/[0-9]*/comm")
	for _, file := range files {
		b, _ := os.ReadFile(file)
		if strings.TrimSpace(string(b)) == string(a.provider) {
			return true
		}
	}
	return false
}

func (a *targetAdapter) Detect() bool {
	if len(a.paths()) > 0 {
		return true
	}
	_, err := exec.LookPath(string(a.provider))
	return err == nil || a.running()
}

type target struct {
	name, value        string
	start, end         int
	portStart, portEnd int
}

var serverLine = regexp.MustCompile("^[ \\t]*server[ \\t]+([^ \\t]+)[ \\t]+([^ \\t\\r#]+)")

func parseServers(src string) []target {
	var out []target
	section := ""
	offset := 0
	for _, line := range strings.SplitAfter(src, "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 {
			switch fields[0] {
			case "backend", "listen":
				if len(fields) > 1 {
					section = fields[1]
				}
			case "frontend", "global", "defaults", "peers", "resolvers", "userlist", "program", "mailers", "cache", "ring", "log-forward", "http-errors":
				section = ""
			case "server":
				if m := serverLine.FindStringSubmatchIndex(line); section != "" && m != nil {
					v := line[m[4]:m[5]]
					if validEndpoint("haproxy", v) {
						out = append(out, target{name: section + " / " + fields[1], value: v, start: offset + m[4], end: offset + m[5]})
					}
				}
			}
		}
		offset += len(line)
	}
	return out
}

func child(n *yaml.Node, keys ...string) *yaml.Node {
	for _, key := range keys {
		if n == nil || n.Kind != yaml.MappingNode {
			return nil
		}
		var next *yaml.Node
		for i := 0; i < len(n.Content); i += 2 {
			if n.Content[i].Value == key {
				next = n.Content[i+1]
			}
		}
		n = next
	}
	return n
}

func items(n *yaml.Node) []*yaml.Node {
	if n != nil && n.Kind == yaml.SequenceNode {
		return n.Content
	}
	return nil
}

// YAML positions are rune based. Refuse aliases, escaped values and
// multiline scalars instead of serializing the entire document again.
func scalarRange(src string, starts []int, n *yaml.Node) (int, int, bool) {
	if n == nil || n.Kind != yaml.ScalarNode || n.Value == "" || strings.ContainsAny(n.Value, "\r\n") {
		return 0, 0, false
	}
	if n.Line < 1 || n.Line > len(starts) {
		return 0, 0, false
	}
	pos := starts[n.Line-1]
	for i := 1; i < n.Column; i++ {
		_, size := utf8.DecodeRuneInString(src[pos:])
		pos += size
	}
	if n.Style == yaml.DoubleQuotedStyle || n.Style == yaml.SingleQuotedStyle {
		pos++
	} else if n.Style != 0 {
		return 0, 0, false
	}
	return pos, pos + len(n.Value), pos <= len(src) && strings.HasPrefix(src[pos:], n.Value)
}

func parseTargets(provider shared.ProxyProviderKind, src string) ([]target, error) {
	if provider == "haproxy" {
		return parseServers(src), nil
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(src), &doc); err != nil {
		return nil, errors.New("invalid proxy YAML")
	}
	if len(doc.Content) == 0 {
		return nil, nil
	}
	root := doc.Content[0]
	starts := []int{0}
	for i, c := range src {
		if c == '\n' {
			starts = append(starts, i+1)
		}
	}
	var out []target
	if provider == "traefik" {
		services := child(root, "http", "services")
		if services == nil || services.Kind != yaml.MappingNode {
			return nil, nil
		}
		for i := 0; i < len(services.Content); i += 2 {
			for _, server := range items(child(services.Content[i+1], "loadBalancer", "servers")) {
				u := child(server, "url")
				if start, end, ok := scalarRange(src, starts, u); ok && validEndpoint(provider, u.Value) {
					out = append(out, target{name: services.Content[i].Value, value: u.Value, start: start, end: end})
				}
			}
		}
	} else {
		for _, cluster := range items(child(root, "static_resources", "clusters")) {
			name := child(cluster, "name")
			if name == nil {
				continue
			}
			for _, group := range items(child(cluster, "load_assignment", "endpoints")) {
				for _, lb := range items(child(group, "lb_endpoints")) {
					sock := child(lb, "endpoint", "address", "socket_address")
					addr, port := child(sock, "address"), child(sock, "port_value")
					s, e, ok := scalarRange(src, starts, addr)
					ps, pe, pok := scalarRange(src, starts, port)
					if !ok || !pok {
						continue
					}
					v := net.JoinHostPort(addr.Value, port.Value)
					if validEndpoint(provider, v) {
						out = append(out, target{name: name.Value, value: v, start: s, end: e, portStart: ps, portEnd: pe})
					}
				}
			}
		}
	}
	return out, nil
}

var hostSyntax = regexp.MustCompile("^[a-zA-Z0-9_.-]+$")
var urlSyntax = regexp.MustCompile("^https?://[a-zA-Z0-9_.:/-]+$")

func validEndpoint(provider shared.ProxyProviderKind, v string) bool {
	if provider == "traefik" {
		u, err := url.Parse(v)
		if err != nil || !urlSyntax.MatchString(v) || !hostSyntax.MatchString(u.Hostname()) || strings.HasSuffix(u.Host, ":") {
			return false
		}
		if u.Port() == "" {
			return true
		}
		v = u.Host
	}
	host, port, err := net.SplitHostPort(v)
	p, perr := strconv.Atoi(port)
	return err == nil && (hostSyntax.MatchString(host) || net.ParseIP(host) != nil) && perr == nil && p > 0 && p <= 65535 && strconv.Itoa(p) == port
}

func (t target) patch(src, v string) string {
	if t.portStart == 0 {
		return src[:t.start] + v + src[t.end:]
	}
	h, p, _ := net.SplitHostPort(v)
	if t.start < t.portStart {
		return src[:t.start] + h + src[t.end:t.portStart] + p + src[t.portEnd:]
	}
	return src[:t.portStart] + p + src[t.portEnd:t.start] + h + src[t.end:]
}

func (a *targetAdapter) read(path string) (string, []target, error) {
	real, err := filepath.EvalSymlinks(path)
	if err != nil || real != filepath.Clean(path) {
		return "", nil, errors.New("unsupported proxy path")
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4<<20 {
		return "", nil, errors.New("unsupported proxy file")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", nil, err
	}
	src := string(b)
	targets, err := parseTargets(a.provider, src)
	return src, targets, err
}

func targetID(path, revision string, t target) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%s", path, t.start, revision))))[:32]
}

func (a *targetAdapter) site(path, revision string, t target) shared.ProxySite {
	return shared.ProxySite{ID: targetID(path, revision, t), Provider: a.provider, Domain: t.name, Upstream: t.value, SourceFile: path, Kind: "endpoint", Editable: true, Enabled: true, SSL: shared.SSLDisabled}
}

func (a *targetAdapter) State() shared.ProxyState {
	st := shared.ProxyState{Provider: a.provider, Running: a.running()}
	for _, path := range a.paths() {
		src, targets, err := a.read(path)
		if err != nil {
			st.LastError = err.Error()
			continue
		}
		revision := fmt.Sprintf("%x", sha256.Sum256([]byte(src)))
		for _, t := range targets {
			st.Sites = append(st.Sites, a.site(path, revision, t))
		}
	}
	return st
}

var errEndpointsOnly = errors.New("only existing endpoints can be edited")

func (a *targetAdapter) AddSite(shared.ProxySiteRequest) (shared.ProxySite, error) {
	return shared.ProxySite{}, errEndpointsOnly
}

func (a *targetAdapter) DeleteSite(string) error { return errEndpointsOnly }

func (a *targetAdapter) UpdateSiteRaw(string, string) (shared.ProxySite, error) {
	return shared.ProxySite{}, errEndpointsOnly
}

func runProxyTool(name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).Run()
}

func (a *targetAdapter) Reload() error {
	if a.provider != "haproxy" {
		return errors.New("reload unavailable")
	}
	return runProxyTool("systemctl", "reload", "haproxy")
}

func (a *targetAdapter) check(path string) error {
	switch a.provider {
	case "haproxy":
		return runProxyTool("haproxy", "-c", "-f", path)
	case "envoy":
		return runProxyTool("envoy", "--mode", "validate", "-c", path)
	default:
		_, _, err := a.read(path)
		return err
	}
}

func (a *targetAdapter) Validate() shared.ProxyValidateResult {
	paths := a.paths()
	if len(paths) == 0 {
		return shared.ProxyValidateResult{Output: "No configuration found"}
	}
	for _, path := range paths {
		if err := a.check(path); err != nil {
			return shared.ProxyValidateResult{Output: err.Error()}
		}
	}
	return shared.ProxyValidateResult{Valid: true, Output: "OK"}
}

func (a *targetAdapter) UpdateSite(id string, req shared.ProxySiteRequest) (shared.ProxySite, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !validEndpoint(a.provider, req.Upstream) {
		return shared.ProxySite{}, errors.New("invalid endpoint")
	}
	for _, path := range a.paths() {
		src, targets, err := a.read(path)
		if err != nil {
			continue
		}
		revision := fmt.Sprintf("%x", sha256.Sum256([]byte(src)))
		for i, t := range targets {
			if targetID(path, revision, t) != id {
				continue
			}
			next := t.patch(src, req.Upstream)
			updated, err := parseTargets(a.provider, next)
			if err != nil || len(updated) != len(targets) || updated[i].value != req.Upstream {
				return shared.ProxySite{}, errors.New("cannot safely update endpoint")
			}
			if err = a.commit(path, src, next); err != nil {
				return shared.ProxySite{}, err
			}
			return a.site(path, fmt.Sprintf("%x", sha256.Sum256([]byte(next))), updated[i]), nil
		}
	}
	return shared.ProxySite{}, errors.New("configuration changed; refresh before saving")
}

func (a *targetAdapter) commit(path, src, next string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	pattern := ".beacle-*"
	if a.provider == "envoy" {
		pattern += ".yaml"
	}
	f, err := os.CreateTemp(filepath.Dir(path), pattern)
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err = f.WriteString(next); err != nil {
		return err
	}
	if err = copyProxyOwner(f, info); err != nil {
		return err
	}
	if err = f.Chmod(info.Mode().Perm()); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = a.check(f.Name()); err != nil {
		return fmt.Errorf("validation failed: %w", err)
	}
	current, err := os.ReadFile(path)
	if err != nil || string(current) != src {
		return errors.New("configuration changed")
	}
	return os.Rename(f.Name(), path)
}

//go:build linux

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"beacle/shared"
)

// networkRoutes serves the panel's Network tab. Everything here only reads;
// firewall changes go through /api/firewall.
func networkRoutes(col Collector, cfg *Config, handle func(string, http.HandlerFunc)) {
	handle("GET /api/network", func(w http.ResponseWriter, r *http.Request) { jsonOut(w, 200, networkOverview()) })
	handle("GET /api/network/ports", func(w http.ResponseWriter, r *http.Request) {
		v, err := networkPorts(col)
		dbOut(w, v, err)
	})
	handle("GET /api/network/connections", func(w http.ResponseWriter, r *http.Request) {
		v, err := networkConnections()
		dbOut(w, v, err)
	})
}

// --- interfaces, routes, DNS -----------------------------------------------------

type ipRoute struct {
	Dst, Gateway, Dev string
}

func networkOverview() shared.NetworkOverview {
	out := shared.NetworkOverview{Interfaces: []shared.NetInterface{}, DNS: dnsServers(), Routes: []shared.NetRoute{}}
	var routes []ipRoute
	for _, fam := range []string{"-4", "-6"} {
		var part []ipRoute
		if raw, err := exec.Command("ip", fam, "-j", "route").Output(); err == nil {
			_ = json.Unmarshal(raw, &part)
		}
		for _, r := range part {
			if strings.HasPrefix(r.Dst, "fe80:") || strings.HasPrefix(r.Dst, "ff00:") || r.Dev == "lo" || r.Dev == "" {
				continue
			}
			routes = append(routes, r)
		}
	}
	defaults := map[string]bool{}
	for _, r := range routes {
		if r.Dst == "default" {
			defaults[r.Dev] = true
		}
	}
	kinds := map[string]string{}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 {
			continue
		}
		n := shared.NetInterface{Name: i.Name, Up: i.Flags&net.FlagUp != 0, Addresses: []string{}}
		addrs, _ := i.Addrs()
		private := len(addrs) > 0
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err != nil || p.Addr().IsLinkLocalUnicast() {
				continue
			}
			n.Addresses = append(n.Addresses, p.Addr().String())
			private = private && !publicAddr(p.Addr())
		}
		n.Kind = interfaceKind(i.Name, defaults[i.Name], private)
		kinds[i.Name] = n.Kind
		// One end of a container's cable: its traffic is docker0's.
		if strings.HasPrefix(i.Name, "veth") {
			continue
		}
		n.RxBytes, n.TxBytes = ifCounter(i.Name, "rx_bytes"), ifCounter(i.Name, "tx_bytes")
		out.Interfaces = append(out.Interfaces, n)
	}
	for _, r := range routes {
		out.Routes = append(out.Routes, shared.NetRoute{To: r.Dst, Via: r.Gateway, Dev: r.Dev, Kind: kinds[r.Dev]})
	}
	return out
}

func interfaceKind(name string, isDefault, private bool) string {
	switch {
	case isDefault:
		return "internet"
	case strings.HasPrefix(name, "beacle"):
		return "beacle"
	case strings.HasPrefix(name, "tailscale"):
		return "tailscale"
	case strings.HasPrefix(name, "docker"), strings.HasPrefix(name, "br-"), strings.HasPrefix(name, "veth"),
		strings.HasPrefix(name, "podman"), strings.HasPrefix(name, "cni"):
		return "containers"
	case private:
		return "private"
	}
	return "other"
}

func ifCounter(name, what string) uint64 {
	b, _ := os.ReadFile("/sys/class/net/" + name + "/statistics/" + what)
	return mustParseUint(strings.TrimSpace(string(b)))
}

var (
	cgnat    = netip.MustParsePrefix("100.64.0.0/10")
	tailnet6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

// publicAddr reports whether the internet can route to a.
func publicAddr(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate() && !cgnat.Contains(a)
}

// dnsServers reads who answers DNS here and times one lookup against each.
func dnsServers() []shared.DNSServer {
	source := "/etc/resolv.conf"
	list := nameservers(source)
	// systemd-resolved puts its own stub there; the real servers are here.
	if len(list) == 1 && list[0] == "127.0.0.53" {
		if real := nameservers("/run/systemd/resolve/resolv.conf"); len(real) > 0 {
			list, source = real, "systemd-resolved"
		}
	}
	out := make([]shared.DNSServer, len(list))
	var wg sync.WaitGroup
	for i, s := range list {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i] = shared.DNSServer{Server: s, MS: dnsTime(s), Source: source}
		}()
	}
	wg.Wait()
	return out
}

func nameservers(file string) []string {
	b, _ := os.ReadFile(file)
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == "nameserver" {
			out = append(out, f[1])
		}
	}
	return out
}

func dnsTime(server string) float64 {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(server, "53"))
	}}
	start := time.Now()
	// The root's name servers: every resolver knows them, and it names nobody.
	if _, err := r.LookupNS(ctx, "."); err != nil {
		return -1
	}
	return float64(time.Since(start).Microseconds()) / 1000
}

// --- ports -----------------------------------------------------------------------

func networkPorts(col Collector) ([]shared.NetPort, error) {
	raw, err := exec.Command("ss", "-tulnpH").Output()
	if err != nil {
		return nil, fmt.Errorf("ss: %v", err)
	}
	ports := parseListeners(string(raw))
	st, fwErr := col.FirewallStatus()
	var containers []shared.ContainerInfo
	if slices.ContainsFunc(ports, func(p shared.NetPort) bool { return p.Process == "docker-proxy" }) {
		containers = col.Docker().Containers
	}
	four, six := families(st)
	public := publicIPv6()
	var chains []nftChain
	if st.Backend == fwBackendNFT && fwErr == nil {
		chains, fwErr = nftInput()
	}
	for i := range ports {
		p := &ports[i]
		for _, n := range st.ProtectedPorts {
			p.Protected = p.Protected || n == p.Port
		}
		p.StartedBy = unitOf(p.PID)
		p.Firewall = st.Backend
		if p.Process == "docker-proxy" {
			p.StartedBy = "container " + containerOf(containers, p.Port, p.Protocol)
			dockerReach(p)
			continue
		}
		if fwErr != nil {
			st = shared.FirewallStatus{Backend: st.Backend, Enabled: true, Rules: []shared.FirewallRule{{Action: "other", Raw: fwErr.Error()}}}
			four, six = st, nil
		}
		if chains != nil {
			four, six := *p, *p
			nftReach(&four, chains, false)
			nftReach(&six, chains, true)
			*p = four
			if four.Reach != "internet" && four.Reach != "server" && six.Reach == "internet" && public && listensPublicV6(p.Addresses) {
				p.Reach, p.Why, p.Detail = "internet", "ipv6", ""
			}
			continue
		}
		v6 := *p
		portReach(p, four)
		if six != nil && p.Reach != "server" && listensPublicV6(p.Addresses) {
			portReach(&v6, *six)
			addIPv6(p, v6, public)
		}
	}
	return ports, nil
}

// parseListeners reads `ss -tulnpH` into one entry per port, with every
// address it listens on: 127.0.0.1 and 0.0.0.0 are very different answers.
func parseListeners(out string) []shared.NetPort {
	idx := map[string]int{}
	ports := []shared.NetPort{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 6 || (f[0] != "tcp" && f[0] != "udp") {
			continue
		}
		addr, port := splitListenAddr(f[4])
		if port == 0 {
			continue
		}
		if strings.HasPrefix(f[4], "*:") {
			addr = "::" // one socket for both IPv4 and IPv6
		}
		addr, _, _ = strings.Cut(addr, "%")
		pid, name := parseSSUsers(strings.Join(f[6:], " "))
		key := f[0] + "/" + strconv.Itoa(port) + "/" + name
		i, ok := idx[key]
		if !ok {
			i = len(ports)
			idx[key] = i
			ports = append(ports, shared.NetPort{Port: port, Protocol: f[0], PID: pid, Process: name})
		}
		if !slices.Contains(ports[i].Addresses, addr) {
			ports[i].Addresses = append(ports[i].Addresses, addr)
		}
	}
	sort.SliceStable(ports, func(i, j int) bool { return ports[i].Port < ports[j].Port })
	return ports
}

// unitOf names the systemd unit a process belongs to.
func unitOf(pid int) string {
	if pid <= 0 {
		return ""
	}
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	for _, l := range strings.Split(string(b), "\n") {
		parts := strings.Split(l, "/")
		for i := len(parts) - 1; i > 0; i-- {
			if strings.HasSuffix(parts[i], ".service") || strings.HasSuffix(parts[i], ".scope") {
				return parts[i]
			}
		}
	}
	return ""
}

func containerOf(list []shared.ContainerInfo, port int, proto string) string {
	for _, c := range list {
		for _, p := range c.Ports {
			if p.PublicPort == port && (p.Protocol == "" || p.Protocol == proto) {
				return c.Name
			}
		}
	}
	return "?"
}

// boundTo sorts listening addresses: everywhere, or only these other ones.
func boundTo(addrs []string) (everywhere bool, only []string) {
	for _, a := range addrs {
		ip, err := netip.ParseAddr(a)
		if err != nil || ip.IsUnspecified() || publicAddr(ip) {
			return true, nil
		}
		if !ip.Unmap().IsLoopback() {
			only = append(only, a)
		}
	}
	return false, only
}

// dockerReach: Docker forwards a published port before the INPUT rules that
// ufw, firewalld and iptables show, so those rules do not protect it.
func dockerReach(p *shared.NetPort) {
	everywhere, only := boundTo(p.Addresses)
	switch {
	case !everywhere && len(only) == 0:
		p.Reach, p.Why = "server", "loopback"
	case !everywhere:
		p.Reach, p.Why, p.Detail = "some", "address", strings.Join(only, ", ")
	default:
		p.Reach, p.Why = "internet", "docker"
		if out, err := runCmd(5*time.Second, "iptables", "-S", "DOCKER-USER"); err == nil {
			for _, l := range strings.Split(out, "\n") {
				if strings.HasPrefix(l, "-A") && !strings.HasSuffix(strings.TrimSpace(l), "-j RETURN") {
					p.Why = "docker_rules"
				}
			}
		}
	}
}

var (
	plainPortRe = regexp.MustCompile(`^[0-9:,-]*$`)
	// The only shapes of a rule whose conditions the listing breaks out in
	// full. Anything else may hold one it does not: another destination, TCP
	// flags, a rate, a country.
	iptablesReadRe = regexp.MustCompile(`^-A \S+( -[spi] \S+| -m (tcp|udp|comment|state|conntrack|multiport|icmp|icmp6)| --(dport|dports|state|ctstate|reject-with|comment|icmp-type) ("(\\.|[^"\\])*"|\S+)| -[jg] \S+)*$`)
	ufwReadRe      = regexp.MustCompile(`^\[\s*\d+\]\s+(Anywhere|[\d,:]+(/(tcp|udp))?|[A-Za-z][A-Za-z ]*?)( \(v6\))?( on \S+)?\s+(ALLOW|DENY|REJECT|LIMIT) IN\s+(Anywhere|[\da-fA-F.:]+(/\d+)?)( \(v6\))?(\s+\(log(-all)?\))?(\s+#.*)?$`)
	richReadRe     = regexp.MustCompile(`^rule( family="ipv[46]")?( source address="[^"]*")?( port port="[^"]*" protocol="[^"]*")?( log( [a-z-]+="[^"]*")*)?( audit)? (accept|drop|reject( type="[^"]*")?)$`)
	ufwOutRe       = regexp.MustCompile(`\s(ALLOW|DENY|REJECT|LIMIT) (OUT|FWD)\s`)
	fwStateRe      = regexp.MustCompile(` --(ct)?state \S+`)
	iptCommentRe   = regexp.MustCompile(` -m comment --comment ("(?:\\.|[^"\\])*"|\S+)`)
	ufwCommentRe   = regexp.MustCompile(`\s+#.*$`)
	fwTargetRe     = regexp.MustCompile(` -[jg] (\S+)`)
	fwKnownRe      = regexp.MustCompile(`^(ts-.*|f2b-.*|DOCKER(-(USER|FORWARD|BRIDGE|CT|INTERNAL|ISOLATION-STAGE-[12]))?|LIBVIRT_.*|LOG|NFLOG|CONNMARK|MARK)$`)
)

// fwBare is a rule without its comment, whose text could pass for the rule's.
func fwBare(raw string) string {
	switch {
	case strings.HasPrefix(raw, "-A "):
		return iptCommentRe.ReplaceAllString(raw, "")
	case strings.HasPrefix(raw, "["):
		return ufwCommentRe.ReplaceAllString(raw, "")
	}
	return raw
}

// fwUnread: the rule holds conditions that are not in its fields.
func fwUnread(raw string) bool {
	switch {
	case strings.HasPrefix(raw, "-A "):
		return !iptablesReadRe.MatchString(strings.Replace(raw, " ! -i lo ", " ", 1))
	case strings.HasPrefix(raw, "["):
		return !ufwReadRe.MatchString(raw)
	case strings.HasPrefix(raw, "rule "):
		return !richReadRe.MatchString(raw)
	}
	return strings.Contains(raw, nftUnread)
}

// portReach decides who gets through to a port of this host, going through
// the rules in order as the firewall does. It says "unknown" rather than
// call a port closed when a rule it cannot read might let someone in.
func portReach(p *shared.NetPort, st shared.FirewallStatus) {
	everywhere, only := boundTo(p.Addresses)
	if !everywhere && len(only) == 0 {
		p.Reach, p.Why = "server", "loopback"
		return
	}
	if !everywhere {
		// The firewall can still close it for everyone. Tailscale lets its own
		// traffic in ahead of these rules, and IPv6 can have rules of its own.
		q := *p
		q.Addresses = []string{"0.0.0.0"}
		portReach(&q, st)
		if q.Reach == "nobody" && !slices.ContainsFunc(only, func(a string) bool {
			ip, err := netip.ParseAddr(a)
			return err != nil || !ip.Unmap().Is4() || tailnet4.Contains(ip.Unmap())
		}) {
			q.Addresses = p.Addresses
			*p = q
			return
		}
		p.Reach, p.Why, p.Detail = "some", "address", strings.Join(only, ", ")
		return
	}
	if !st.Enabled || st.Backend == fwBackendNone {
		p.Reach, p.Why = "internet", "no_firewall"
		return
	}
	var some []string
	unsure := false
	settle := func(open bool, why string) {
		switch {
		case open:
			p.Reach, p.Why = "internet", why
		case unsure:
			p.Reach, p.Why = "unknown", "unknown"
		case len(some) > 0:
			p.Reach, p.Why, p.Detail = "some", "rule", strings.Join(some, ", ")
		default:
			p.Reach, p.Why = "nobody", why
		}
	}
	rules := st.Rules
	if st.Backend == fwBackendFirewalld {
		// firewalld looks at every deny before any allow.
		rules = slices.Clone(rules)
		sort.SliceStable(rules, func(i, j int) bool { return rules[i].Action == "deny" && rules[j].Action != "deny" })
	}
	for _, r := range rules {
		// Outgoing rules say nothing about who gets in, and a block for IPv6
		// alone leaves IPv4 open.
		bare := fwBare(r.Raw)
		v6Deny := r.Action == "deny" && st.Backend == fwBackendFirewalld && strings.Contains(bare, `family="ipv6"`)
		if ufwOutRe.MatchString(bare) || v6Deny || r.Interface == "lo" || (r.Proto != "any" && r.Proto != "" && r.Proto != p.Protocol && r.Proto != "all") {
			continue
		}
		readable := plainPortRe.MatchString(r.Port)
		if readable && !fwPortCovers(r.Port, p.Port) {
			continue
		}
		if m := fwStateRe.FindString(" " + bare); m != "" && !strings.Contains(m, "NEW") &&
			!strings.Contains(bare, "! --ctstate") && !strings.Contains(bare, "! --state") {
			continue // answers to connections made from here
		}
		conditional := !readable || fwUnread(r.Raw)
		if st.Backend == fwBackendUFW {
			// A rule for one of the server's addresses says nothing about the others.
			_, to, _ := strings.Cut(r.Raw, "]")
			if _, dest := ufwDest(strings.TrimSpace(to)); dest {
				conditional = true
			}
		}
		switch r.Action {
		case "allow":
			switch {
			case conditional:
				unsure = true
			case r.Interface != "":
				some = append(some, r.Interface)
			case r.Source != "" && r.Source != "0.0.0.0/0" && r.Source != "::/0":
				if !slices.Contains(some, r.Source) {
					some = append(some, r.Source)
				}
			default:
				settle(true, "rule")
				return
			}
		case "deny":
			if !conditional && r.Interface == "" && r.Source == "" {
				settle(false, "rule")
				return
			}
		default:
			if !knownChain(r.Raw) {
				unsure = true
			}
		}
	}
	settle(st.DefaultIncoming == "allow", "default")
}

// knownChain: chains of programs that only block, or only let in their own
// traffic, and so do not open a port.
func knownChain(raw string) bool {
	m := fwTargetRe.FindStringSubmatch(fwBare(raw))
	return m != nil && fwKnownRe.MatchString(m[1]) || strings.Contains(raw, nftNoVerdict)
}

// nftReach puts together what the chains say: each of them has to let a
// connection in. v6 picks which of the two internets is asked about.
func nftReach(p *shared.NetPort, chains []nftChain, v6 bool) {
	other := "ip6"
	if v6 {
		other = "ip"
	}
	order := []string{"internet", "some", "unknown", "nobody"}
	best := *p
	portReach(&best, shared.FirewallStatus{}) // as if there were no chain
	for _, c := range chains {
		if c.family == other {
			continue
		}
		q := *p
		portReach(&q, shared.FirewallStatus{Backend: fwBackendNFT, Enabled: true, DefaultIncoming: c.policy, Rules: c.rules})
		if q.Reach == "server" {
			*p = q
			return
		}
		worse := slices.Index(order, q.Reach) > slices.Index(order, best.Reach)
		if worse || best.Why == "no_firewall" || (q.Reach == best.Reach && q.Why == "rule") {
			best = q
		}
	}
	*p = best
}

func listensPublicV6(addrs []string) bool {
	for _, a := range addrs {
		ip, err := netip.ParseAddr(a)
		if err != nil || (ip.Is6() && !ip.Is4In6() && (ip.IsUnspecified() || publicAddr(ip))) {
			return true
		}
	}
	return false
}

// families splits what a firewall says into its IPv4 and its IPv6 half. six is
// nil when the firewall's rules count for both.
func families(st shared.FirewallStatus) (four shared.FirewallStatus, six *shared.FirewallStatus) {
	switch st.Backend {
	case fwBackendIptables:
		other := ip6Status()
		return st, &other
	case fwBackendUFW:
		four, other := st, st
		four.Rules, other.Rules = ufwOutside("iptables", "ufw"), ufwOutside("ip6tables", "ufw6")
		own4, own6 := splitUfw(st.Rules)
		four.Rules, other.Rules = append(four.Rules, own4...), append(other.Rules, own6...)
		return four, &other
	}
	return st, nil
}

// splitUfw sorts ufw's numbered rules by the address family each is for.
func splitUfw(rules []shared.FirewallRule) (four, six []shared.FirewallRule) {
	for _, r := range rules {
		if strings.Contains(fwBare(r.Raw), "(v6)") || strings.Contains(r.Source, ":") {
			six = append(six, r)
		} else {
			four = append(four, r)
		}
	}
	return four, six
}

// ip6Status is the IPv6 side of an iptables firewall. Without an ip6tables
// that can be asked, nothing is taken to filter.
func ip6Status() shared.FirewallStatus {
	out, err := runCmd(5*time.Second, "ip6tables", "-S", "INPUT")
	if err != nil {
		return shared.FirewallStatus{}
	}
	st := shared.FirewallStatus{Backend: fwBackendIptables, Enabled: true}
	st.Rules, st.DefaultIncoming = parseIptablesRules(out)
	return st
}

// ufwOutside lists what lets traffic in before ufw's own rules are asked:
// accepts put into INPUT by hand, and ports opened in before.rules. ufw's own
// defaults there are for DHCP and for discovery over multicast.
func ufwOutside(bin, prefix string) []shared.FirewallRule {
	input, _ := runCmd(5*time.Second, bin, "-S", "INPUT")
	before, _ := runCmd(5*time.Second, bin, "-S", prefix+"-before-input")
	return parseUfwOutside(input, before)
}

func parseUfwOutside(input, before string) []shared.FirewallRule {
	var out []shared.FirewallRule
	for _, l := range strings.Split(input, "\n") {
		if strings.Contains(l, "-j ufw") {
			break
		}
		if strings.HasPrefix(l, "-A INPUT ") && strings.Contains(l, " -j ACCEPT") && !iptablesOwnRe.MatchString(l) {
			out = append(out, parseIptablesLine(l, 0))
		}
	}
	for _, l := range strings.Split(before, "\n") {
		if strings.Contains(l, " -j ACCEPT") && strings.Contains(l, " --dport") && !strings.Contains(l, " --sport ") &&
			!strings.Contains(l, " -d 224.") && !strings.Contains(l, " -d 239.") && !strings.Contains(l, " -d ff02:") {
			out = append(out, parseIptablesLine(l, 0))
		}
	}
	for i := range out {
		out[i].ID = "" // not ufw's to number or delete
	}
	return out
}

// addIPv6 opens up a port's answer by what IPv6 lets through. Without a public
// IPv6 address only the local networks can use it.
func addIPv6(p *shared.NetPort, six shared.NetPort, public bool) {
	switch {
	case p.Reach == "internet":
	case public && six.Reach == "internet":
		p.Reach, p.Why, p.Detail = "internet", "ipv6", ""
	case public && six.Reach == "unknown":
		p.Reach, p.Why, p.Detail = "unknown", "unknown", ""
	case six.Reach == "some" && p.Reach == "nobody":
		p.Reach, p.Why, p.Detail = six.Reach, six.Why, six.Detail
	case six.Reach == "some" && p.Reach == "some" && p.Detail != six.Detail:
		p.Detail += ", " + six.Detail
	}
}

func publicIPv6() bool {
	addrs, _ := net.InterfaceAddrs()
	return slices.ContainsFunc(addrs, func(a net.Addr) bool {
		p, err := netip.ParsePrefix(a.String())
		return err == nil && p.Addr().Is6() && publicAddr(p.Addr())
	})
}

// --- connections -----------------------------------------------------------------

func networkConnections() ([]shared.NetConnection, error) {
	raw, err := exec.Command("ss", "-tnpH", "state", "established").Output()
	if err != nil {
		return nil, fmt.Errorf("ss: %v", err)
	}
	listen, err := exec.Command("ss", "-tlnH").Output()
	if err != nil {
		return nil, fmt.Errorf("ss: %v", err)
	}
	ours := map[int]bool{}
	for _, l := range strings.Split(string(listen), "\n") {
		if f := strings.Fields(l); len(f) >= 4 {
			_, port := splitListenAddr(f[3])
			ours[port] = true
		}
	}
	return parseConnections(string(raw), ours, sshdPorts()), nil
}

func parseConnections(out string, ours map[int]bool, sshPorts []int) []shared.NetConnection {
	idx := map[string]int{}
	list := []shared.NetConnection{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		_, lport := splitListenAddr(f[2])
		peer, pport := splitListenAddr(f[3])
		peer, _, _ = strings.Cut(peer, "%")
		ip, err := netip.ParseAddr(peer)
		if err != nil || ip.Unmap().IsLoopback() {
			continue
		}
		_, name := parseSSUsers(strings.Join(f[4:], " "))
		c := shared.NetConnection{Address: ip.Unmap().String(), Port: pport, Process: name}
		if ours[lport] {
			c.Inbound, c.Port = true, lport
			c.SSH = (slices.Contains(sshPorts, lport) || strings.HasPrefix(name, "sshd")) && !sshPreAuth(strings.Join(f[4:], " "))
		}
		key := fmt.Sprintf("%s/%d/%v/%s", c.Address, c.Port, c.Inbound, name)
		if i, ok := idx[key]; ok {
			list[i].Count++
			list[i].SSH = list[i].SSH || c.SSH
			continue
		}
		c.Count = 1
		idx[key] = len(list)
		list = append(list, c)
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].Count > list[j].Count })
	return list
}

var (
	ssPids = regexp.MustCompile(`pid=(\d+)`)
	// The titles sshd gives the process that talks to a stranger. A user name
	// is part of them, but the end is sshd's.
	sshPreAuthTitle = regexp.MustCompile(`( \[(net|accepted|preauth)\])[\x00 ]*$`)
	procTitle       = func(pid string) string {
		b, _ := os.ReadFile("/proc/" + pid + "/cmdline")
		return string(b)
	}
)

// sshPreAuth tells a connection nobody has signed in on yet, which must not
// keep its address from being blocked. In doubt it says no.
func sshPreAuth(users string) bool {
	return slices.ContainsFunc(ssPids.FindAllStringSubmatch(users, -1), func(m []string) bool {
		return sshPreAuthTitle.MatchString(procTitle(m[1]))
	})
}

// guardAddress refuses to block an address that someone administering this
// server is using, or a range that holds one.
func guardAddress(source string) error {
	source, err := unmapSource(source)
	if err != nil {
		return err
	}
	p, err := netip.ParsePrefix(source)
	if err != nil {
		a := netip.MustParseAddr(source)
		p = netip.PrefixFrom(a, a.BitLen())
	}
	conns, err := networkConnections()
	if err != nil {
		return err
	}
	for _, c := range conns {
		if a, err := netip.ParseAddr(c.Address); err == nil && c.SSH && p.Contains(a) {
			return fmt.Errorf("someone is signed in over SSH from %s right now, so Beacle does not block it", c.Address)
		}
	}
	if a := transport.panelAddr(); a.IsValid() && p.Contains(a) {
		return fmt.Errorf("the Beacle panel connects from %s, so Beacle does not block it", a)
	}
	mine, _ := net.InterfaceAddrs()
	for _, m := range mine {
		if a, err := netip.ParsePrefix(m.String()); err == nil && p.Contains(a.Addr()) {
			return fmt.Errorf("%s is this server's own address", a.Addr())
		}
	}
	if p.Addr().IsLoopback() || cgnat.Overlaps(p) || tailnet6.Overlaps(p) {
		return fmt.Errorf("%s is a Tailscale or local address; Beacle itself may come in that way", source)
	}
	return nil
}

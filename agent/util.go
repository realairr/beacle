package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// screenName rejects anything that is not a plain session name. The name lands
// in a `screen -S` argument, so this is the boundary that keeps a crafted name
// from turning into extra arguments or shell syntax.
func screenName(name string) (string, error) {
	if name == "" || len(name) > 64 {
		return "", fmt.Errorf("session name must be 1-64 characters")
	}
	for _, r := range name {
		ok := r == '-' || r == '_' || r == '.' ||
			(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if !ok {
			return "", fmt.Errorf("session name may only contain letters, digits, dot, dash and underscore")
		}
	}
	if strings.HasPrefix(name, "-") {
		return "", fmt.Errorf("session name may not start with a dash")
	}
	return name, nil
}

// shellQuote wraps a value for safe use inside the shell string screen
// executes. Paths come from a picker, but a directory really can contain a
// quote, and the command field is free text.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// screenLines builds what gets typed into a screen session: a cd, then the
// command, as two independent lines — exactly what a person would type.
// Joining them with && meant a failed cd swallowed the command and the whole
// thing arrived as a single line. An empty dir means the session's own
// starting directory, so no cd is sent at all.
func screenLines(dir, command string) []string {
	var lines []string
	if dir != "" {
		lines = append(lines, "cd "+shellQuote(dir))
	}
	return append(lines, strings.TrimSpace(command))
}

func randomID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// fetchPublicIPs asks ipify for egress v4 and v6 independently. IPv6-only hosts
// (GCE free tier, Mikrus) have no answer on the v4 endpoint.
func fetchPublicIPs() (v4, v6 string) {
	v4 = fetchIPFromURL("https://api.ipify.org")
	v6 = fetchIPFromURL("https://api6.ipify.org")
	if v6 == "" {
		v6 = fetchIPFromURL("https://api64.ipify.org")
	}
	v4 = strings.Trim(v4, "[]")
	v6 = strings.Trim(v6, "[]")
	return v4, v6
}

// fetchPublicIP is the egress address used for map geolocation: IPv4 when present,
// otherwise global IPv6.
func fetchPublicIP() string {
	v4, v6 := fetchPublicIPs()
	if agentGeoEgressOK(v4) {
		return v4
	}
	if agentGeoEgressOK(v6) {
		return v6
	}
	return ""
}

func fetchIPFromURL(url string) string {
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// agentGeoEgressOK mirrors backend geo rules enough to skip obvious junk before register.
func agentGeoEgressOK(ip string) bool {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return false
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	if parsed.IsLoopback() || parsed.IsPrivate() || parsed.IsLinkLocalUnicast() || parsed.IsUnspecified() {
		return false
	}
	if ip4 := parsed.To4(); ip4 != nil {
		return ip4[0] != 100 || ip4[1] < 64 || ip4[1] > 127
	}
	// Tailscale ULA fd7a:115c:a1e0::/48
	return !(parsed[0] == 0xfd && parsed[1] == 0x7a && parsed[2] == 0x11 && parsed[3] == 0x5c)
}

// lanCandidate is one unicast address on one interface, for pickLanIP.
type lanCandidate struct {
	ifName string
	up     bool
	ip     net.IP
}

// pickLanIP returns the first 192.168.x.x among up, non-virtual interfaces.
func pickLanIP(cands []lanCandidate) string {
	for _, c := range cands {
		if !c.up || isVirtualIface(c.ifName) {
			continue
		}
		if ip4 := c.ip.To4(); ip4 != nil && ip4[0] == 192 && ip4[1] == 168 {
			return ip4.String()
		}
	}
	return ""
}

func isVirtualIface(name string) bool {
	for _, p := range []string{"lo", "docker", "veth", "br-", "virbr", "tailscale", "tun", "tap", "wg", "zt"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// lanIPv4 reports the machine's home-LAN address for the Servers IP list.
// Datacenter boxes have no 192.168.x.x on a physical NIC, so they report
// nothing and the panel shows no LAN row for them.
// shortcut: homes on 10/172.16 LANs report nothing too; widen if one shows up.
func lanIPv4() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var cands []lanCandidate
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipNet.IP
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
				continue
			}
			cands = append(cands, lanCandidate{
				ifName: iface.Name,
				up:     iface.Flags&net.FlagUp != 0,
				ip:     ip,
			})
		}
	}
	return pickLanIP(cands)
}

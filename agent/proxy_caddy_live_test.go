//go:build linux

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"beacle/shared"
)

// Needs root and a Caddy service that may be written to: BEACLE_CADDY=1.
func TestBadSiteOnRealCaddy(t *testing.T) {
	if os.Getenv("BEACLE_CADDY") == "" || os.Geteuid() != 0 {
		t.Skip("set BEACLE_CADDY=1 and run as root next to a scratch Caddy")
	}
	const file = "/etc/caddy/Caddyfile"
	a := &caddyAdapter{dir: "/etc/caddy/beacle.d", caddyfile: file}
	service := func(do string) {
		t.Helper()
		_ = exec.Command("systemctl", "reset-failed", "caddy").Run() // systemd allows five starts in ten seconds
		if out, err := exec.Command("systemctl", do, "caddy").CombinedOutput(); err != nil {
			t.Fatal(string(out))
		}
		a.runningAt = a.runningAt.AddDate(-1, 0, 0)
	}
	write := func(s string) {
		t.Helper()
		_ = os.RemoveAll(a.dir)
		if err := os.WriteFile(file, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	files := func() int {
		f, _ := filepath.Glob(a.dir + "/*.caddy")
		return len(f)
	}
	good := shared.ProxySiteRequest{Domain: "a.example.com", Upstream: "3000", BasicAuthUser: "u",
		BasicAuthHash: "$2a$14$Zkx19XLiW6VYouLHR5NmfOFU0z2GTNmpkT/5qqR7hx4IjWJPDhjvG", AccessLog: true}
	bad := good
	bad.Domain, bad.BasicAuthHash = "b.example.com", "not-a-hash"

	for _, state := range []string{"restart", "stop"} {
		write(":8081 {\n\trespond ok\n}\n")
		service(state)
		site, err := a.AddSite(good)
		if err != nil {
			t.Fatalf("%s: %v", state, err)
		}
		if _, err := a.AddSite(bad); err == nil || files() != 1 {
			t.Fatalf("%s: a site Caddy cannot load was kept: %v, %d files", state, err, files())
		} else {
			t.Log(state, err)
		}
		bad.Domain = "a.example.com"
		if _, err := a.UpdateSite(site.ID, bad); err == nil {
			t.Fatalf("%s: update kept", state)
		}
		bad.Domain = "b.example.com"
		// Typed by hand.
		raw, _ := os.ReadFile(a.sitePath(site.ID))
		if _, err := a.UpdateSiteRaw(site.ID, a.dialect("http://a.example.com {\n\tbasic_auth {\n\t\tu not-a-hash\n\t}\n}")); err == nil {
			t.Fatalf("%s: bad raw config kept", state)
		}
		if now, _ := os.ReadFile(a.sitePath(site.ID)); string(now) != string(raw) {
			t.Fatalf("%s: raw config changed", state)
		}
		if _, err := a.UpdateSiteRaw(site.ID, "http://a.example.com {\n\trespond hi\n}"); err != nil {
			t.Fatalf("%s: good raw config: %v", state, err)
		}
		if state == "restart" != (a.lastError == "") {
			t.Fatalf("%s: %q", state, a.lastError)
		}
		service("restart")
	}

	// Only the service has this variable, so the agent cannot read the config.
	_ = os.MkdirAll("/etc/systemd/system/caddy.service.d", 0o755)
	drop := "/etc/systemd/system/caddy.service.d/beacle-test.conf"
	defer func() { _ = os.Remove(drop); _ = exec.Command("systemctl", "daemon-reload").Run() }()
	write("{$BSITE} {\n\trespond ok\n}\n:8081 {\n\trespond ok\n}\n")
	if err := os.WriteFile(drop, []byte("[Service]\nEnvironment=BSITE=:8082\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = exec.Command("systemctl", "daemon-reload").Run()
	service("restart")
	t.Logf("the agent finds: %q", a.adapt())
	if _, err := a.AddSite(good); err != nil || files() != 1 {
		t.Fatalf("a good site was refused: %v", err)
	}
	service("restart")
}

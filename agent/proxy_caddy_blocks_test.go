package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCaddySeparateSchemes(t *testing.T) {
	dir := t.TempDir()
	a := &caddyAdapter{dir: dir, caddyfile: filepath.Join(dir, "Caddyfile")}
	src := "http://example.org {\n redir https://{host}{uri}\n}\nhttps://example.org {\n root * /srv/docs\n import common_site\n}\n"
	if err := os.WriteFile(a.caddyfile, []byte(src), 0600); err != nil {
		t.Fatal(err)
	}
	sites := a.loadCaddyfileSites(nil)
	if len(sites) != 2 || sites[0].ID == sites[1].ID {
		t.Fatal(sites)
	}
	if _, err := a.UpdateSiteRaw("caddyfile:example.org", sites[1].RawConfig); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatal(err)
	}
}

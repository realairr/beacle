//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"beacle/shared"
)

// Audit 9ffe86a F-07: a role name with $ must not end the quoted block early,
// and a database with $ in its name stays usable.
func TestNameCannotCloseDollarBlock(t *testing.T) {
	if !dbOldName.MatchString("shop$eu") {
		t.Fatal("a name with $ was refused")
	}
	name := "x$beacle$; DROP TABLE t; --"
	q := pgGrant("shop$eu", name, shared.DBFull)
	tag := regexp.MustCompile(`DO (\$beacle_[0-9a-f]{16}\$)`).FindStringSubmatch(q)
	if tag == nil || strings.Count(q, tag[1]) != 2 || strings.Contains(name, tag[1]) {
		t.Fatalf("block: %q", tag)
	}
	if again := pgGrant("shop$eu", name, shared.DBFull); strings.Contains(again, tag[1]) {
		t.Fatal("the same quote twice")
	}
}

// Audit 9ffe86a F-06: a doubled quote inside a quoted name is still inside it.
func TestPgQuotedKeepsDoubledQuotesInOneName(t *testing.T) {
	q := []byte(`GRANT x ON "a""b"" ON ""c" TO y`)
	got := string(pgQuoted.ReplaceAll(q, []byte("q")))
	if want := "GRANT x ON q TO y"; got != want {
		t.Fatalf("quoted name split: got %q, want %q", got, want)
	}
}

// Audit 2.3.6 F-13: a unicode-escaped set_config must not pass as a plain read.
func TestOnlyReadsRefusesUnicodeEscapes(t *testing.T) {
	if onlyReads([]byte(`SELECT U&'\0073et_config'('x', 'y', false)`)) {
		t.Fatal("U& escape treated as read-only")
	}
	if !onlyReads([]byte(`SELECT 1 + 2`)) {
		t.Fatal("plain SELECT refused")
	}
}

// F-04: a file put next to a .json by hand goes out as a foreign one.
func TestSendStoredUnrecordedIsForeign(t *testing.T) {
	dir := t.TempDir()
	m := &dbManager{cfg: &Config{path: filepath.Join(dir, "config")}, recv: map[string]*dbIncoming{}}
	p := filepath.Join(dir, "shop_2026-01-01_120000.sql.gz")
	if err := errors.Join(m.rememberDir(dir), os.WriteFile(p, []byte("x"), 0o600),
		os.WriteFile(p+".json", []byte(`{"file":"shop_2026-01-01_120000.sql.gz","database":"shop","sha256":"abc"}`), 0o600)); err != nil {
		t.Fatal(err)
	}
	for _, recorded := range []bool{false, true} {
		if recorded {
			m.record(p, "abc")
		}
		j, err := m.sendStored(shared.DBSend{Path: p, Addr: "127.0.0.1:1", Token: "x"})
		if err != nil {
			t.Fatal(err)
		}
		if own := strings.HasPrefix(j.Engine, "send-shop_"); own != recorded {
			t.Fatalf("recorded %v: sent as %q", recorded, j.Engine)
		}
	}
}

// F-08: no folder is made behind a link into a protected place.
func TestBackupDirBehindLink(t *testing.T) {
	dir := t.TempDir()
	m := &dbManager{cfg: &Config{path: filepath.Join(dir, "config")}}
	link := filepath.Join(dir, "link")
	if err := os.Symlink("/usr", link); err != nil {
		t.Fatal(err)
	}
	if _, err := m.backupDir(filepath.Join(link, "beacle-test-dir", "x")); err == nil {
		t.Fatal("accepted")
	}
	if _, err := os.Stat("/usr/beacle-test-dir"); err == nil {
		t.Fatal("a folder was made in /usr")
	}
}

// F-09: a cancelled job stops reading.
func TestDiscardStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	if err := discardCtx(ctx, bytes.NewReader(make([]byte, 1<<20))); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := discardCtx(ctx, bytes.NewReader(make([]byte, 1<<20))); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

// F-12: a link to a socket is no socket, and with files off a link in the
// backup folder does not lead out of it.
func TestLinksAreNotFollowed(t *testing.T) {
	dir := t.TempDir()
	l, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := os.Symlink(filepath.Join(dir, "s"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if isSocket(filepath.Join(dir, "link")) {
		t.Fatal("a link was taken for a socket")
	}
	if os.MkdirAll(shared.DBBackupDir, 0o700) != nil {
		t.Skip("needs root for the backup folder")
	}
	secret, link := filepath.Join(dir, "secret.sql"), filepath.Join(shared.DBBackupDir, "beacle-test-link.sql")
	defer os.Remove(link)
	if err := errors.Join(os.WriteFile(secret, []byte("x"), 0o600), os.Symlink(secret, link)); err != nil {
		t.Fatal(err)
	}
	m := &dbManager{cfg: &Config{DisableFiles: true, path: filepath.Join(dir, "config")}}
	if _, err := m.restore(&dbEngine{}, shared.DBRestoreRequest{Path: link}); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("%v", err)
	}
}

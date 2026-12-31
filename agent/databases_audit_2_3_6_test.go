//go:build linux

package main

import "testing"

// Audit 9ffe86a F-07: a role name with $ would end the $beacle$ block early.
func TestOldNameCannotCloseDollarBlock(t *testing.T) {
	if dbOldName.MatchString("x$beacle$; DO $$ SELECT 1 $$") {
		t.Fatal("a name with $ was accepted")
	}
	if !dbOldName.MatchString("shop_user") {
		t.Fatal("a plain name was refused")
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

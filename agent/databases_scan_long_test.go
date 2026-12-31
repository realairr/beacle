//go:build linux

package main

import (
	"strings"
	"testing"

	"beacle/shared"
)

// A long INSERT is only kept up to sqlKeep. Where that cuts a text in half,
// the words in it are still data.
func TestLongInsertCutInsideAText(t *testing.T) {
	row := "(1,'" + strings.Repeat("a story with a select few ", 200) + "'),"
	text := "INSERT INTO `t` VALUES " + strings.Repeat(row, 60) + "(2,'x');\n"
	if len(text) < sqlKeep {
		t.Fatal("too short to be cut")
	}
	if _, err := checkText(t, "x.sql", shared.DBMySQL, text, false); err != nil {
		t.Fatal(err)
	}
	// A real subquery before the cut is still seen.
	if _, err := checkText(t, "x.sql", shared.DBMySQL, "INSERT INTO `t` VALUES ((SELECT 1),'"+strings.Repeat("a", sqlKeep)+"');\n", false); err == nil {
		t.Fatal("a subquery was accepted")
	}
}

func TestInsertThatReadsAServerFile(t *testing.T) {
	for text, good := range map[string]bool{
		"INSERT INTO `t` VALUES (LOAD_FILE('/etc/shadow'));\n":      false,
		"INSERT INTO `t` VALUES (1,(load_file ('/etc/shadow')));\n": false,
		"INSERT INTO `load_file` VALUES ('LOAD_FILE(1)');\n":        true,
	} {
		if _, err := checkText(t, "x.sql", shared.DBMySQL, text, false); (err == nil) != good {
			t.Errorf("%s: %v", text, err)
		}
	}
}

func TestBackupsStayOutOfDatabaseFolders(t *testing.T) {
	for dir, bad := range map[string]bool{
		"/var/lib/mysql": true, "/var/lib/mysql/shop": true, "/var/lib/postgresql/16": true, "/var/lib/pgsql": true,
		"/var/lib/mysql-backups": false, "/srv/backups": false,
	} {
		if dbBadDir(dir) != bad {
			t.Errorf("%s: want bad=%v", dir, bad)
		}
	}
}

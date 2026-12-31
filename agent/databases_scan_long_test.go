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

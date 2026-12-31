//go:build linux

package main

import (
	"strings"
	"testing"

	"beacle/shared"
)

// Audit 2.3.6 (F-01, F-03): the MySQL scanner must see an INSERT … SELECT
// that is hidden behind executable comments or a long run of spaces.
func TestMySQLScanSeesHiddenSelect(t *testing.T) {
	pad := strings.Repeat(" ", 5000)
	for name, text := range map[string]string{
		"executable comments glue SELECT":  "INSERT INTO t (a) /*!50000 SELECT*//*!50000 1*/;\n",
		"long run of spaces before SELECT": "INSERT INTO `t` (a)" + pad + "SELECT 1 FROM mysql.user;\n",
	} {
		if _, err := checkText(t, "x.sql", shared.DBMySQL, text, false); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := checkText(t, "x.sql", shared.DBMySQL, "INSERT INTO `t` VALUES (1,'a');\n", false); err != nil {
		t.Errorf("plain insert refused: %v", err)
	}
}

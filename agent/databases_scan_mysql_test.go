//go:build linux

package main

import (
	"strings"
	"testing"

	"beacle/shared"
)

// Audit 9ffe86a (F-01, F-03, F-02 part): the MySQL scanner must refuse
// statements that read other tables or change server settings when the
// words are split by executable comments or hidden behind long runs of spaces.
func TestMySQLScanRefusesHiddenSelectAndSettings(t *testing.T) {
	pad := strings.Repeat(" ", 5000)
	for name, text := range map[string]string{
		"comment splits GLOBAL setting":    "SET /*!50000 GLOBAL*/max_connections = 1;\n",
		"comment splits after a value":     "SET @@session.sql_mode = '', /*!50000 GLOBAL*/max_connections = 1;\n",
		"comments glue GLOBAL and name":    "SET @a=1,/*!50000GLOBAL*//*!50000max_connections*/=1;\n",
		"long run of spaces before SELECT": "INSERT INTO `t` (a)" + pad + "SELECT 1 FROM mysql.user;\n",
		"subquery in VALUES":               "INSERT INTO t (a) VALUES (1)/*!50000 ,(SELECT 1)*/;\n",
		"subquery in VALUES, plain":        "INSERT INTO t VALUES ((SELECT user FROM mysql.user));\n",
		"subquery in SET":                  "SET @v = (SELECT 1);\n",
	} {
		if _, err := checkText(t, "x.sql", shared.DBMySQL, text, false); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A dump's own statements, and a word inside a text or a name, stay allowed.
	for name, text := range map[string]string{
		"plain insert":       "INSERT INTO `t` VALUES (1,'a');\n",
		"select as a text":   "INSERT INTO `t` VALUES (1,'SELECT * FROM mysql.user');\n",
		"select as a column": "INSERT INTO `t` (`select`) VALUES (1);\n",
	} {
		if _, err := checkText(t, "x.sql", shared.DBMySQL, text, false); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
}

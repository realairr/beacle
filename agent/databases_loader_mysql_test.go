//go:build linux

package main

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"beacle/shared"
)

func TestDefinersAreBlanked(t *testing.T) {
	for text, want := range map[string]string{
		"/*!50003 CREATE*/ /*!50017 DEFINER=`root`@`localhost`*/ /*!50003 TRIGGER t BEFORE INSERT ON a FOR EACH ROW SET NEW.b = 1 */;\n":   "/*!50003 CREATE*/ /*!50017 */ /*!50003 TRIGGER t BEFORE INSERT ON a FOR EACH ROW SET NEW.b = 1 */;",
		"/*!50001 CREATE ALGORITHM=UNDEFINED */\n/*!50013 DEFINER=`a``b`@`%` SQL SECURITY DEFINER */\n/*!50001 VIEW `v` AS SELECT 1 */;\n": "/*!50001 CREATE ALGORITHM=UNDEFINED */ /*!50013 SQL SECURITY DEFINER */ /*!50001 VIEW `v` AS SELECT 1 */;",
		"CREATE OR REPLACE definer = 'root'@'localhost' FUNCTION f() RETURNS int RETURN 1;\n":                                              "CREATE OR REPLACE FUNCTION f() RETURNS int RETURN 1;",
		"CREATE DEFINER=CURRENT_USER() PROCEDURE p() SELECT 1;\n":                                                                          "CREATE PROCEDURE p() SELECT 1;",
		"INSERT INTO `t` VALUES ('CREATE DEFINER=`root`@`localhost` VIEW');\nCREATE TABLE `t` (`definer` int, definer int);\n":             "INSERT INTO `t` VALUES ('CREATE DEFINER=`root`@`localhost` VIEW'); CREATE TABLE `t` (`definer` int, definer int);",
	} {
		f, err := checkText(t, "x.sql", shared.DBMySQL, text, false)
		if err != nil {
			t.Fatalf("%q: %v", text, err)
		}
		got, err := io.ReadAll(&blankReader{r: strings.NewReader(text), aside: f.aside})
		if err != nil || len(got) != len(text) {
			t.Fatal(err, len(got), len(text))
		}
		if s := strings.Join(strings.Fields(string(got)), " "); s != want {
			t.Errorf("got  %s\nwant %s", s, want)
		}
	}
}

func TestRenamedErrors(t *testing.T) {
	const own = "ERROR 1054 (42S22) at line 171: Unknown column 'shop.t.a' in 'SELECT'\n"
	for text, bad := range map[string]bool{
		"--------------\nCREATE VIEW\n" + own:                                   false,
		own + "ERROR 1146 (42S02) at line 9: Table 'trial.v' doesn't exist\n":   false,
		"ERROR 1146 (42S02) at line 9: Table 'trial.v' doesn't exist\n":         true,
		own + "ERROR 1064 (42000) at line 9: You have an error near 'shop.t'\n": true,
		"ERROR 1054 (42S22) at line 1: Unknown column 'b' in 'INSERT INTO'\n":   true,
	} {
		r := renamedErrors{of: "'shop.", trial: "'trial."}
		for i := range text {
			_, _ = r.Write([]byte(text[i : i+1]))
		}
		if (r.bad != "") != bad {
			t.Errorf("%q: %q", text, r.bad)
		}
	}
}

// What a replacement that goes wrong leaves behind. copy is a backup of a
// database whose views and triggers belong to a loading user.
func testMyReplace(t *testing.T, m *dbManager, e *dbEngine, sql func(string) string, copy string, wait func(shared.DBJob, error) shared.DBJob) {
	const db, rows = "swap_db", "SELECT group_concat(a ORDER BY a) FROM swap_db.old;"
	fresh := func() {
		sql("DROP DATABASE IF EXISTS swap_db; CREATE DATABASE swap_db; CREATE TABLE swap_db.old (a int); INSERT INTO swap_db.old VALUES (1), (2);" +
			"DROP USER IF EXISTS swap@localhost; CREATE USER swap@localhost IDENTIFIED BY 'Swap-pass-1!'; GRANT ALL ON swap_db.* TO swap@localhost;")
	}
	locked := func() bool { return strings.Contains(sql("SHOW CREATE USER swap@localhost;"), "ACCOUNT LOCK") }
	rights := func() string {
		return sql("SELECT count(*) FROM mysql.db WHERE left(user, 13) = 'beacle_files_' AND db LIKE 'swap%';")
	}
	replace := func(path string) shared.DBJob {
		t.Helper()
		return wait(m.restore(e, shared.DBRestoreRequest{Path: path, Database: db, Replace: true}))
	}
	defer sql("DROP DATABASE IF EXISTS swap_db; DROP USER IF EXISTS swap@localhost;")

	// It names the database, so there is no trial and it fails after the drop.
	fresh()
	bad := filepath.Join(t.TempDir(), "bad.sql")
	if err := os.WriteFile(bad, []byte("CREATE TABLE `swap_db`.`x` (a int);\nCREATE TABLE `swap_db`.`x` (a int);\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := replace(bad); !strings.Contains(r.Error, "put back from the safety copy") || sql(rows) != "1,2" || locked() || rights() != "0" {
		t.Fatalf("rollback: %q, rows %s, locked %v, rights %s", r.Error, sql(rows), locked(), rights())
	}

	// The rights its views need come with it and go with it.
	if r := replace(copy); r.Error != "" || rights() == "0" || sql("SELECT count(*) FROM swap_db.v;") == "0" {
		t.Fatalf("copy: %q, rights %s", r.Error, rights())
	}
	if r := wait(m.deleteDatabase(e, db)); r.Error != "" || rights() != "0" {
		t.Fatalf("delete: %q, rights %s", r.Error, rights())
	}

	// The agent stops right after the drop.
	stop := func() (safe, mark string) {
		t.Helper()
		fresh()
		b := wait(m.backup(e, shared.DBBackupRequest{Database: db}))
		if b.Error != "" {
			t.Fatal(b.Error)
		}
		j := &dbJob{DBJob: shared.DBJob{ID: dbRandom(8), Engine: e.ID, Kind: "restore", Database: db}}
		if err := m.mark(j, func(k *dbMark) {
			k.Accounts, k.Safe, k.Create = []string{"'swap'@'localhost'"}, b.Backup.Path, "CREATE DATABASE `swap_db`;"
		}); err != nil {
			t.Fatal(err)
		}
		sql("ALTER USER swap@localhost ACCOUNT LOCK; DROP DATABASE swap_db; CREATE DATABASE swap_db; CREATE TABLE swap_db.half (a int);")
		return b.Backup.Path, m.markFile(j.ID)
	}
	start := func() shared.DBJob {
		m.jobs = nil
		m.recoverInterrupted()
		j := wait(m.jobList()[0], nil)
		time.Sleep(time.Second) // unlocking comes after
		return j
	}
	{
		_, mark := stop()
		if r := start(); !strings.Contains(r.Error, "old state was put back") || sql(rows) != "1,2" || locked() {
			t.Fatalf("after a stop: %q, locked %v", r.Error, locked())
		}
		if _, err := os.Stat(mark); err == nil {
			t.Fatal("the note is left")
		}

		// Cancelled before the server answers: nothing is touched, apps stay out.
		_, mark = stop()
		m.jobs = nil
		b, _ := os.ReadFile(mark)
		if err := os.WriteFile(mark, []byte(strings.ReplaceAll(string(b), `"engine":"`, `"engine":"gone-`)), 0o600); err != nil {
			t.Fatal(err)
		}
		m.recoverInterrupted()
		waiting := m.jobList()[0]
		if !waiting.Running {
			t.Fatal("gave up on a server that is down")
		}
		if err := m.cancelJob(waiting.ID); err != nil {
			t.Fatal(err)
		}
		if r := wait(waiting, nil); !strings.Contains(r.Error, "cancelled before") || !locked() {
			t.Fatalf("cancelled: %q, locked %v", r.Error, locked())
		}
		_ = os.Remove(mark)

		// Someone unlocked the app: their work must not be replaced.
		_, _ = stop()
		sql("ALTER USER swap@localhost ACCOUNT UNLOCK;")
		if r := start(); !strings.Contains(r.Error, "repaired") || sql("SELECT count(*) FROM swap_db.half;") != "0" {
			t.Fatalf("after a repair: %q", r.Error)
		}

		// A damaged safety copy leaves the app out, until a restore over it works.
		good := filepath.Join(t.TempDir(), "good.sql")
		if err := os.WriteFile(good, []byte("CREATE TABLE old (a int);\nINSERT INTO old VALUES (1), (2);\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		safe, mark := stop()
		if err := os.WriteFile(safe, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		b, _ = os.ReadFile(mark)
		if err := os.WriteFile(mark, []byte(strings.Replace(string(b), `"safe"`, `"failed":true,"safe"`, 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		if r := start(); !strings.Contains(r.Error, "could not be put back") || !locked() {
			t.Fatalf("no way back: %q, locked %v", r.Error, locked())
		}
		if r := replace(good); r.Error != "" || sql(rows) != "1,2" || locked() {
			t.Fatalf("restored by hand: %q, locked %v", r.Error, locked())
		}
		if _, err := os.Stat(mark); err == nil {
			t.Fatal("the note is left")
		}
	}
}

// Needs root and a MariaDB or MySQL that may be written to: BEACLE_MY=1 for
// the system service, or BEACLE_MY=<name> for a container.
func TestLoaderOnMySQL(t *testing.T) {
	name := os.Getenv("BEACLE_MY")
	if name == "" || os.Geteuid() != 0 {
		t.Skip("set BEACLE_MY=1 and run as root next to a scratch MariaDB or MySQL")
	}
	var e *dbEngine
	engines := systemEngines
	if name != "1" {
		engines = func() []*dbEngine { return dockerEngines(name) }
	}
	for _, x := range engines() {
		if x.Kind == shared.DBMySQL {
			e = x
		}
	}
	if e == nil {
		t.Fatal("no MariaDB or MySQL")
	}
	if err := e.summary(); err != nil {
		t.Fatal(err)
	}
	t.Log(e.Name, e.Version)
	try := func(q string) (string, error) {
		rows, err := e.sql("", q)
		var out []string
		for _, r := range rows {
			out = append(out, strings.Join(r, "|"))
		}
		return strings.Join(out, " "), err
	}
	sql := func(q string) string {
		t.Helper()
		out, err := try(q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return out
	}
	for _, db := range []string{"src_db", "copy_db", "own_db", "again_db", "evil_db", "victim"} {
		sql("DROP DATABASE IF EXISTS " + db + ";")
	}
	loaders := "SELECT concat(user, '@', host) FROM mysql.user WHERE left(user, 13) = 'beacle_files_';"
	for _, u := range strings.Fields(sql(loaders)) {
		sql("DROP USER " + myUser(u) + ";")
	}
	sql("DROP USER IF EXISTS shop@localhost; CREATE USER shop@localhost IDENTIFIED BY 'Shop-pass-1!'; CREATE DATABASE src_db; CREATE DATABASE victim; GRANT ALL ON src_db.* TO shop@localhost;")
	// A default MySQL 8 lets nobody but an administrator make triggers.
	if v, _ := try("SELECT @@log_bin AND NOT @@log_bin_trust_function_creators;"); v == "1" {
		t.Log("binary log on: a loading user may not make triggers")
		defer func() { _, _ = try("SET GLOBAL log_bin_trust_function_creators = 0;") }()
		sql("SET GLOBAL log_bin_trust_function_creators = 1;")
	}
	sql("CREATE TABLE victim.log (who varchar(80));")
	if _, err := e.sql("src_db", `CREATE TABLE t (a int PRIMARY KEY, b varchar(20)); CREATE TABLE n (n int);
DELIMITER ;;
CREATE DEFINER=shop@localhost TRIGGER tr AFTER INSERT ON t FOR EACH ROW BEGIN INSERT INTO n VALUES (NEW.a); END;;
CREATE DEFINER=root@localhost FUNCTION f() RETURNS int DETERMINISTIC RETURN 7;;
CREATE DEFINER=root@localhost PROCEDURE p() BEGIN SELECT 1; END;;
CREATE DEFINER=root@localhost EVENT ev ON SCHEDULE EVERY 1 YEAR DO SET @a = 1;;
DELIMITER ;
INSERT INTO t VALUES (1, 'x;y'), (2, 'DEFINER=');
CREATE DEFINER=shop@localhost SQL SECURITY DEFINER VIEW v AS SELECT a FROM t;`); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	_ = os.Chmod(dir, 0o755)
	m := &dbManager{cfg: &Config{path: filepath.Join(dir, "config")}, recv: map[string]*dbIncoming{}}
	wait := func(j shared.DBJob, err error) shared.DBJob {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		for {
			time.Sleep(50 * time.Millisecond)
			for _, x := range m.jobList() {
				if x.ID == j.ID && !x.Running {
					return x
				}
			}
		}
	}
	restore := func(path, db string, replace bool) shared.DBJob {
		t.Helper()
		return wait(m.restore(e, shared.DBRestoreRequest{Path: path, Database: db, Replace: replace}))
	}
	definers := func(db string) string {
		return sql("SELECT DISTINCT if(left(definer, 13) = 'beacle_files_', 'loader', definer) FROM (SELECT convert(definer USING utf8mb4) COLLATE utf8mb4_bin AS definer FROM information_schema.views WHERE table_schema = '" + db + "'" +
			" UNION ALL SELECT convert(definer USING utf8mb4) COLLATE utf8mb4_bin FROM information_schema.triggers WHERE trigger_schema = '" + db + "'" +
			" UNION ALL SELECT convert(definer USING utf8mb4) COLLATE utf8mb4_bin FROM information_schema.routines WHERE routine_schema = '" + db + "'" +
			" UNION ALL SELECT convert(definer USING utf8mb4) COLLATE utf8mb4_bin FROM information_schema.events WHERE event_schema = '" + db + "') x ORDER BY 1;")
	}
	content := "SELECT (SELECT count(*) FROM %.t), (SELECT count(*) FROM %.n), (SELECT count(*) FROM %.v), %.f();"

	j := wait(m.backup(e, shared.DBBackupRequest{Database: "src_db"}))
	if j.Error != "" {
		t.Fatal(j.Error)
	}
	// The same file without Beacle's note of it is one from somewhere else.
	foreign := filepath.Join(dir, "foreign.sql.gz")
	if out, err := exec.Command("cp", j.Backup.Path, foreign).CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	for _, replace := range []bool{false, true} {
		if r := restore(foreign, "copy_db", replace); r.Error != "" {
			t.Fatalf("replace %v: %s", replace, r.Error)
		}
		if got := definers("copy_db"); got != "loader" {
			t.Fatalf("definers: %s", got)
		}
		if got := sql(strings.ReplaceAll(content, "%", "copy_db")); got != "2|2|2|7" {
			t.Fatalf("content: %s", got)
		}
		// Its trigger still works, with the account locked.
		sql("INSERT INTO copy_db.t VALUES (3, 'z');")
	}
	if got := sql("SELECT count(*) FROM information_schema.schemata WHERE left(schema_name, 15) = 'beacle_restore_';"); got != "0" {
		t.Fatal("a trial database is left")
	}

	// Beacle's own backup keeps who everything belongs to.
	if r := restore(j.Backup.Path, "own_db", false); r.Error != "" {
		t.Fatal(r.Error)
	}
	if got := definers("own_db"); got != "root@localhost shop@localhost" {
		t.Fatalf("own definers: %s", got)
	}
	// Sent here by another server, the same file is a foreign one.
	m.cfg.VPSID = "elsewhere"
	if r := restore(j.Backup.Path, "own_db", true); r.Error != "" || definers("own_db") != "loader" {
		t.Fatalf("received: %q, definers %s", r.Error, definers("own_db"))
	}
	m.cfg.VPSID = ""

	// Beacle's backup of a database that came from somewhere else works under
	// another name, also where its loading user does not exist.
	j = wait(m.backup(e, shared.DBBackupRequest{Database: "copy_db"}))
	if j.Error != "" {
		t.Fatal(j.Error)
	}
	for _, gone := range []bool{false, true} {
		if gone {
			for _, u := range strings.Fields(sql(loaders)) {
				sql("DROP USER " + myUser(u) + ";")
			}
		}
		if r := restore(j.Backup.Path, "again_db", gone); r.Error != "" {
			t.Fatal(r.Error)
		}
		sql("INSERT INTO again_db.t VALUES (4, 'w');")
		if got := sql(strings.ReplaceAll(content, "%", "again_db")); got != "4|4|4|7" {
			t.Fatalf("user gone %v: %s", gone, got)
		}
	}

	t.Run("replace", func(t *testing.T) { testMyReplace(t, m, e, sql, j.Backup.Path, wait) })

	before := len(strings.Fields(sql(loaders)))
	evil := filepath.Join(dir, "evil.sql")
	for what, text := range map[string]string{
		"a trigger that runs during the load": "CREATE TABLE t (a int);\nDELIMITER ;;\nCREATE DEFINER=`root`@`localhost` TRIGGER x AFTER INSERT ON t FOR EACH ROW BEGIN INSERT INTO victim.log VALUES (current_user()); END;;\nDELIMITER ;\nINSERT INTO t VALUES (1);\n",
		"a trigger on another database":       "CREATE TRIGGER x AFTER INSERT ON victim.log FOR EACH ROW SET @a = 1;\n",
		"reading the accounts":                "CREATE TABLE t AS SELECT user FROM mysql.user;\n",
		"a definer spelled past the check":    "CREATE /* x */ DEFINER /* y */ = root@localhost FUNCTION f() RETURNS int DETERMINISTIC RETURN 1;\n",
	} {
		if err := os.WriteFile(evil, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		r := restore(evil, "evil_db", false)
		if !strings.Contains(r.Error, "without administrator rights") {
			t.Fatalf("%s: %q", what, r.Error)
		}
		t.Log(what+":", r.Error)
		if got := sql("SELECT (SELECT count(*) FROM victim.log), (SELECT count(*) FROM information_schema.triggers WHERE trigger_schema = 'victim'), (SELECT count(*) FROM information_schema.schemata WHERE schema_name = 'evil_db');"); got != "0|0|0" {
			t.Fatalf("%s: %s", what, got)
		}
	}
	if got := len(strings.Fields(sql(loaders))); got != before {
		t.Fatalf("failed loads left %d users", got-before)
	}
	// Nothing left in the file's name can be signed in with.
	for _, u := range strings.Fields(sql(loaders)) {
		if got := sql("SHOW CREATE USER " + myUser(u) + ";"); !strings.Contains(got, "ACCOUNT LOCK") {
			t.Fatalf("not locked: %s", got)
		}
	}
}

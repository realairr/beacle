//go:build linux

package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"beacle/shared"
)

func checkText(t *testing.T, name, kind, text string, zip bool) (*dbFile, error) {
	t.Helper()
	b := []byte(text)
	if zip {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		_, _ = gz.Write(b)
		_ = gz.Close()
		b = buf.Bytes()
	}
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	var n atomic.Int64
	return checkDBFile(context.Background(), p, kind, &n)
}

const pgHead, pgTail = "--\n-- PostgreSQL database dump\n--\n", "-- PostgreSQL database dump complete\n"

func TestCheckDBFile(t *testing.T) {
	long := strings.Repeat("x", 600<<10)
	f, err := checkText(t, "a.sql.gz", "", pgHead+
		"ALTER TABLE public.t OWNER TO shop_app;\nALTER SCHEMA s OWNER TO \"Old \"\"App\";\n"+
		"GRANT SELECT ON TABLE public.t TO reporting;\nREVOKE USAGE ON SCHEMA public FROM PUBLIC;\n"+
		"ALTER DEFAULT PRIVILEGES FOR ROLE maker IN SCHEMA public GRANT ALL ON TABLES TO taker;\n"+
		"COPY public.t (a) FROM stdin;\n\\connect evil\nALTER TABLE x OWNER TO nobody;\n"+long+"\n\\.\n"+pgTail, true)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.roles, " "); got != `"Old ""App" maker reporting shop_app taker` || f.kind != shared.DBPostgres {
		t.Fatalf("roles %s, kind %s", got, f.kind)
	}
	for name, text := range map[string]string{
		"cut":              pgHead + "CREATE TABLE a(b int);\n",
		"connect":          pgHead + "\\connect other\n" + pgTail,
		"after row":        pgHead + long + "\n\\connect other\n" + pgTail,
		"create db":        "-- MySQL dump\nCREATE DATABASE /*!32312 IF NOT EXISTS*/ `x`;\n-- Dump completed\n",
		"versioned":        "-- MySQL dump\n/*!40000 DROP DATABASE IF EXISTS `x`*/;\n-- Dump completed\n",
		"use":              "INSERT INTO a VALUES (1);\nuse mysql;\n",
		"custom":           "PGDMP\x01",
		"cluster":          "--\n-- PostgreSQL database cluster dump\n--\n",
		"empty":            "",
		"indented":         "INSERT INTO a VALUES (1);\n  USE mysql;\n",
		"commented":        "/* x */ USE `mysql`;\n",
		"same line":        "SELECT 1; DROP DATABASE shop;\n",
		"account":          "GRANT ALL ON *.* TO a@b;\n",
		"after body":       "DELIMITER ;;\nCREATE PROCEDURE p() BEGIN SELECT 1; END ;;\nDELIMITER ;\nUSE x;\n",
		"shell":            pgHead + "\\! id > /tmp/x\n" + pgTail,
		"shell late":       pgHead + "SELECT 1 \\! id\n;\n" + pgTail,
		"shell E":          pgHead + "SELECT E'\\'' \\! id ';\n" + pgTail,
		"shell E2":         pgHead + "SELECT E'a'\n'\\'' \\! id ';\n" + pgTail,
		"shell cmt":        pgHead + "/* COPY t FROM stdin; */\n\\! id\n" + pgTail,
		"program":          pgHead + "COPY t FROM PROGRAM 'id';\n" + pgTail,
		"strings off":      pgHead + "SET standard_conforming_strings=off;\nSELECT '\\'' \\! id ';\n" + pgTail,
		"encoding":         pgHead + "SET client_encoding = 'GBK';\n" + pgTail,
		"names":            pgHead + "SET NAMES 'SJIS';\n" + pgTail,
		"computed setting": pgHead + "SELECT pg_catalog.set_config('standard_conforming' || '_strings', 'off', false);\n" + pgTail,
		"unicode setting":  pgHead + "SET U&\"\\0073tandard_conforming_strings\" = off;\n" + pgTail,
		"dollar on number": pgHead + "ALTER TABLE t ALTER a SET DEFAULT 1$a$;\n\\! id\n$a$;\n" + pgTail,
		"dollar on dollar": pgHead + "ALTER TABLE t ALTER a SET DEFAULT $$x$$$a$;$a$;\n" + pgTail,
		"text on number":   pgHead + "ALTER TABLE t ALTER a SET DEFAULT 1e'\\';\n" + pgTail,
		"vertical tab":     pgHead + "SELECT\v1;\n" + pgTail,
		"bare begin":       pgHead + "CREATE FUNCTION public.begin() RETURNS int LANGUAGE sql AS 'SELECT 1';\nCOPY t FROM stdin;\n\\! id\n\\.\n" + pgTail,
		"begin in atomic":  pgHead + "CREATE FUNCTION f() RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT 1 AS begin; END;\nCOPY t FROM stdin;\n\\! id\n\\.\n" + pgTail,
		"set_config":       pgHead + "SELECT set_config('standard_conforming_strings', 'off', false);\n" + pgTail,
		"copy out":         pgHead + "COPY (SELECT i FROM stdin) TO STDOUT;\n\\! id\n\\.\n" + pgTail,
		"open text":        pgHead + "SELECT 'abc\n" + pgTail,
		"do block":         pgHead + "DO $$ BEGIN PERFORM 1; END $$;\n" + pgTail,
		"copy file":        pgHead + "COPY t TO '/tmp/x';\n" + pgTail,
		"query":            pgHead + "SELECT pg_read_file('/etc/passwd');\n" + pgTail,
		"pg account":       pgHead + "CREATE ROLE x SUPERUSER;\n" + pgTail,
		"after func":       pgHead + "CREATE FUNCTION f() RETURNS int LANGUAGE sql BEGIN ATOMIC\n SELECT 1;\nEND;\nDO $$ $$;\n" + pgTail,
		"call":             "CALL p();\n",
		"out file":         "SELECT 1 INTO OUTFILE '/tmp/x';\n",
		"from select":      "INSERT INTO t (a) SELECT load_file('/etc/passwd');\n",
		"gtid":             "-- MySQL dump\nSET @@GLOBAL.GTID_PURGED='x';\n-- Dump completed\n",
		"set list":         "SET @a = 1, GLOBAL general_log = 1;\n",
		"prepared":         "SET @q = 'DROP DATABASE x';\nPREPARE s FROM @q;\n",
		"statement":        "SET STATEMENT max_statement_time=1 FOR DROP DATABASE x;\n",
		"dot line":         "SET @@global.\ngeneral_log = 1;\n",
		"quote name":       "SET @`a'b` = 1, GLOBAL general_log = 1, @c = '';\n",
		"analyze":          "ANALYZE TABLE mysql.user UPDATE HISTOGRAM ON x WITH 2 BUCKETS;\n",
		"setval more":      "SELECT SETVAL(`s`, 1, 0), load_file('/etc/passwd');\n",
		"lo export":        pgHead + "SELECT pg_catalog.lo_export(1, '/tmp/x');\n" + pgTail,
		"second call":      pgHead + "SELECT pg_catalog.setval('s', 1), pg_catalog.lo_export(1, '/tmp/x');\n" + pgTail,
		"atomic arg":       pgHead + "CREATE FUNCTION f(begin atomic) RETURNS int LANGUAGE sql RETURN 1;\nCOPY t TO '/tmp/x';\n" + pgTail,
		"long drop":        "DROP TABLE a," + strings.Repeat(" ", 200<<10) + "mysql.user;\n",
		"mode second":      "SET @a=1, sql_mode='NO_BACKSLASH_ESCAPES';\nSET @b='x\\', GLOBAL general_log=1, @c='';\n",
		"mode concat":      "SET sql_mode=CONCAT('NO_BACKSLASH','_ESCAPES');\nSET @b='x\\';\nDROP DATABASE o;\n# ';\n",
		"mode var":         "SET @m='NO_BACKSLASH_ESCAPES';\nSET sql_mode=@m;\n",
		"mode tick":        "SET `sql_mode`=CONCAT('a');\n",
		"mode number":      "SET sql_mode=1048576;\n",
		"mode fake":        "SET @saved_sql_mode=CONCAT('NO_BACKSLASH','_ESCAPES');\n",
		"mode quoted":      "SET @'saved_sql_mode'='x';\n",
		"mode kept":        "SET sql_mode='NO_BACKSLASH_ESCAPES';\nSET @saved_sql_mode=@@sql_mode;\nSET sql_mode=@saved_sql_mode;\nSET @b='x\\';\nDROP DATABASE o;\n# ';\n",
		"mode select":      "CREATE TABLE z AS SELECT @saved_sql_mode:=CONCAT('NO_BACKSLASH','_ESCAPES') x;\n",
		"mode into":        "CREATE TABLE z AS SELECT 'x' INTO @`OLD_SQL_MODE`;\n",
		"mode far":         "CREATE TABLE z AS SELECT " + strings.Repeat(" ", 200<<10) + "@saved_sql_mode:='x';\n",
		"mode accent":      "CREATE TABLE z AS SELECT @s\u00e1ved_sql_mode:='x';\n",
		"mode slash":       "CREATE TABLE z AS SELECT @'\\saved_sql_mode':='x';\n",
		"mode slash2":      "CREATE TABLE z AS SELECT @\"saved_sq\\l_mode\":='x';\n",
		"mode trig":        "CREATE TRIGGER t BEFORE INSERT ON a FOR EACH ROW SET @saved_sql_mode='x';\n",
		"mode set":         "SET @saved_sq\u013a_mode:='x';\n",
		"server":           "CREATE SERVER s FOREIGN DATA WRAPPER mysql OPTIONS (HOST 'x');\n",
		"membership":       pgHead + "GRANT pg_monitor TO shop;\n" + pgTail,
		"role note":        pgHead + "COMMENT ON ROLE postgres IS 'x';\n" + pgTail,
	} {
		if _, err := checkText(t, "x.sql", shared.DBMySQL, text, false); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Text, comments and function bodies are not commands.
	for kind, text := range map[string]string{
		shared.DBPostgres: pgHead + "\\restrict abc123\nCOMMENT ON TABLE t IS 'Orders.\nUse the id.\n\\! x\nit''s \\';\n" +
			"CREATE FUNCTION f() RETURNS text LANGUAGE sql AS $_$\nDROP DATABASE x; \\c y $$ $1\n$_$;\n-- \\! no\n" +
			"SET client_encoding = 'UTF8';\nSET standard_conforming_strings = on;\nSELECT pg_catalog.set_config('search_path', '', false);\n" +
			"COPY public.\"from program\" (id, \"a (from stdin)\") FROM stdin;\n1\tit's\n\\.\n\nALTER TABLE t OWNER TO shop;\nALTER TABLE ONLY public.names ADD CONSTRAINT x UNIQUE (id);\n\\unrestrict abc123\n" + pgTail,
		shared.DBMySQL: "/*M!999999\\- enable the sandbox mode */\n-- MariaDB dump\n/*!40101 SET NAMES utf8mb4 */;\nINSERT INTO `t` VALUES (1,'it\\'s\nuse x;\n','a''b',5--3);\n" +
			"DELIMITER ;;\n/*!50003 CREATE*/ /*!50017 DEFINER=`root`@`localhost`*/ /*!50003 PROCEDURE `p`()\nBEGIN\n  -- don't\n  # it's\n  SELECT 1;\nuse this;\nEND */;;\nDELIMITER ;\n" +
			"/*!50003 CREATE*/ /*!50017 DEFINER=`a.b`@`%`*/ /*!50003 TRIGGER `shop`.`t1` BEFORE INSERT ON `t` FOR EACH ROW SET @a = 1 */;\n-- Dump completed\n",
	} {
		f, err := checkText(t, "fine.sql", "", text, false)
		if err != nil {
			t.Errorf("%s: %v", kind, err)
		} else if got := strings.Join(append(f.roles, f.dbs...), " "); got != "shop" || f.raw != int64(len(text)) {
			t.Errorf("%s: names %q, size %d", kind, got, f.raw)
		}
	}
	for kind, text := range map[string]string{
		shared.DBPostgres: pgHead + "CREATE FUNCTION public.f() RETURNS integer\n    LANGUAGE sql\n    BEGIN ATOMIC\n SELECT 1;\n SELECT CASE WHEN true THEN 2 END AS \"case\";\nEND;\n" +
			"CREATE RULE r AS\n    ON INSERT TO public.t DO ( INSERT INTO public.a VALUES (1);\n DELETE FROM public.b;\n);\n" +
			"CREATE USER MAPPING FOR u SERVER s;\nSELECT pg_catalog.setval('public.s', 4, true);\nSELECT pg_catalog.lo_create('1');\nBEGIN;\nCOMMIT;\n" +
			"SELECT * FROM pg_catalog.pg_restore_relation_stats('version', 1);\n" + pgTail,
		shared.DBMySQL: "-- MySQL dump\nSET @saved_cs_client = @@character_set_client;\nSET @@SESSION.SQL_LOG_BIN= 0;\nDROP TABLE IF EXISTS `with`;\n" +
			"LOCK TABLES `with` WRITE;\nINSERT INTO `with` VALUES ('SET GLOBAL x=1');\nINSERT INTO `my-select` (`a`) VALUES (1);\nSET @a = ', GLOBAL x = 1';\nUNLOCK TABLES;\n" +
			"DELIMITER ;;\n/*!50003 CREATE*/ /*!50020 DEFINER=`root`@`%`*/ /*!50003 PROCEDURE `p`()\nBEGIN SET @ilość=1; SET @old_sql_mode=@@sql_mode; END */;;\n" +
			"/*!50003 CREATE*/ /*!50017 DEFINER=`root`@`%`*/ /*!50003 TRIGGER `t` BEFORE INSERT ON `a` FOR EACH ROW SET @użytkownik=1, @old_sql_mode_x=2 */;;\nDELIMITER ;\n" +
			"SELECT SETVAL(`seq`, 2, 0);\nDO SETVAL(`seq`, 1001, 0);\nDO SETVAL(`s(2) ``x)`, -5, 1, 2);\n" +
			"/*!80002 ANALYZE TABLE `o``d d` UPDATE HISTOGRAM ON `to tal` WITH 100 BUCKETS */;\n-- Dump completed\n",
	} {
		if _, err := checkText(t, "dumped.sql", kind, text, false); err != nil {
			t.Errorf("%s: %v", kind, err)
		}
	}
	// Another database named in a list, which the restore then refuses.
	for _, text := range []string{"DROP TABLE a, mysql.user;\n", "RENAME TABLE a TO b, c TO mysql.d;\n"} {
		if f, err := checkText(t, "x.sql", shared.DBMySQL, text, false); err != nil || strings.Join(f.dbs, " ") != "mysql" {
			t.Errorf("%q: %v", text, err)
		}
	}
	if f, err := checkText(t, "plain.sql", shared.DBPostgres, "CREATE TABLE a(b int);\n", false); err != nil || f.kind != "" {
		t.Errorf("plain SQL: %v", err)
	}
}

func TestDockerDatabases(t *testing.T) {
	var list []dockerInspect
	if err := json.Unmarshal([]byte(`[
	 {"Name":"/shop","Config":{"Env":["PG_MAJOR=17","POSTGRES_PASSWORD=x"]},"State":{"Running":true},"NetworkSettings":{"Ports":{"5432/tcp":[{"HostIp":"127.0.0.1","HostPort":"5544"},{"HostIp":"0.0.0.0","HostPort":"5544"}]}}},
	 {"Name":"/blog","Config":{"Env":["MARIADB_VERSION=1:11.4"]},"State":{"Running":true},"NetworkSettings":{"Ports":{"3306/tcp":null}}},
	 {"Name":"/off","Config":{"Env":["MYSQL_VERSION=8"]},"State":{"Running":false}},
	 {"Name":"/web","Config":{"Env":["PATH=/bin"]},"State":{"Running":true}}]`), &list); err != nil {
		t.Fatal(err)
	}
	got := dockerDatabases(list)
	if len(got) != 2 || got[0].ID != "docker-shop" || got[0].Exposure != "public" || got[0].Port != 5544 ||
		got[1].Name != "MariaDB" || got[1].Exposure != "none" {
		t.Fatalf("%+v", got)
	}
}

func TestExposure(t *testing.T) {
	for addrs, want := range map[string]string{"127.0.0.1 ::1": "local", "*": "public", "::": "public", "127.0.0.1 10.0.0.2": "private", "100.100.1.1": "private", "203.0.113.5": "public"} {
		e := &dbEngine{}
		for a := range strings.FieldsSeq(addrs) {
			e.expose(a)
		}
		if e.Exposure != want {
			t.Errorf("%s: %s, want %s", addrs, e.Exposure, want)
		}
	}
}

func TestMySQLGrantPattern(t *testing.T) {
	if q := myGrant("my_app", "bob@10.0.0.%", shared.DBFull); q != "GRANT ALL PRIVILEGES ON `my\\_app`.* TO 'bob'@'10.0.0.%';" {
		t.Fatal(q)
	}
	if got := myUnpattern(`my\\_app`); got != "my_app" {
		t.Fatal(got)
	}
}

func TestPlaces(t *testing.T) {
	got := placesFrom("/dev/sda1 / ext4 rw 0 0\nproc /proc proc rw 0 0\n/dev/sdb1 /mnt/big\\040disk xfs rw 0 0\n/dev/sda1 /var/lib/docker/x ext4 rw 0 0\n/dev/sr0 /cd ext4 ro 0 0\n/dev/sda2 /boot ext4 rw 0 0\n",
		func(string) uint64 { return 7 })
	if len(got) != 2 || got[0].Path != "/" || got[1].Path != "/mnt/big disk" {
		t.Fatalf("%+v", got)
	}
}

// Only the announced server, with the announced token, gets a file in, once.
func TestReceiveBackup(t *testing.T) {
	m := newDBManager(&Config{path: filepath.Join(t.TempDir(), "config.json")})
	dir := t.TempDir()
	announce := func(token string) { m.recv[token] = &dbIncoming{from: "100.64.0.9", dir: dir, timer: timeNever()} }
	do := func(method, token, from, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, shared.DBReceivePath+token, strings.NewReader(body))
		r.RemoteAddr = from + ":1234"
		w := httptest.NewRecorder()
		m.receive(w, r)
		return w
	}
	meta := func(sum, file string) string {
		b, _ := json.Marshal(shared.DBBackup{File: file, Database: "shop", SHA256: sum})
		return string(b)
	}
	const sum = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" // "hello"
	announce("tok")
	if do("PUT", "other", "100.64.0.9", "hello").Code != 404 || do("PUT", "tok", "100.64.0.8", "hello").Code != 404 {
		t.Fatal("a stranger was let in")
	}
	if c := do("PUT", "tok", "100.64.0.9", "hello").Code; c != http.StatusNoContent {
		t.Fatal(c)
	}
	if w := do("POST", "tok", "100.64.0.9", meta(sum, "shop.sql.gz")); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "shop.sql.gz")); string(b) != "hello" {
		t.Fatal("file not stored")
	}
	if do("PUT", "tok", "100.64.0.9", "again").Code != 404 {
		t.Fatal("token worked twice")
	}
	for _, bad := range []string{meta("00", "shop.sql.gz"), meta(sum, "../shop.sql.gz"), meta(sum, "authorized_keys")} {
		announce("t2")
		do("PUT", "t2", "100.64.0.9", "hello")
		if do("POST", "t2", "100.64.0.9", bad).Code != 400 {
			t.Errorf("accepted %s", bad)
		}
	}
	left, _ := os.ReadDir(dir)
	if len(left) != 2 {
		t.Fatalf("leftovers: %v", left)
	}
}

func timeNever() *time.Timer { return time.NewTimer(time.Hour) }

// Whoever owns the backup folder must not get root to write somewhere else.
func TestBackupFolderLinks(t *testing.T) {
	m := newDBManager(&Config{path: filepath.Join(t.TempDir(), "config.json")})
	dir, victim := t.TempDir(), filepath.Join(t.TempDir(), "victim")
	_ = os.WriteFile(victim, []byte("keep"), 0o600)
	_ = os.Symlink(victim, filepath.Join(dir, "shop.sql.gz.json"))
	f, err := newPart(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := finishPart(f, &shared.DBBackup{File: "shop.sql.gz", Database: "shop"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Fatalf("wrote through the link: %s", b)
	}
	if _, ok := readMeta(filepath.Join(dir, "shop.sql.gz")); !ok {
		t.Fatal("description missing")
	}
	_ = os.Symlink("/etc", filepath.Join(dir, "backups"))
	if _, err := m.backupDir(filepath.Join(dir, "backups")); err == nil {
		t.Fatal("a link to /etc was accepted")
	}
}

func TestMyLockable(t *testing.T) {
	users := [][]string{
		{"'app'", "'%'", "1", "1"}, {"'root'", "'localhost'", "1", "0"}, {"'other'", "'%'", "0", "1"},
		{"'writers'", "''", "1", "0"}, {"'team'", "''", "0", "0"}, {"'viarole'", "'%'", "0", "1"},
	}
	roles := [][]string{{"'team'", "''", "'viarole'", "'%'"}, {"'writers'", "''", "'team'", "''"}}
	got := myLockable(users, roles)
	if len(got) != 2 || got[0][0] != "'app'" || got[1][0] != "'viarole'" {
		t.Fatal(got)
	}
}

func TestBackupRecordAndSockets(t *testing.T) {
	m := newDBManager(&Config{path: filepath.Join(t.TempDir(), "config.json")})
	m.record("/b/a.sql.gz", "one")
	m.record("/b/b.sql.gz", "two")
	m.record("/b/a.sql.gz", "")
	if r := m.records(); len(r) != 1 || r["/b/b.sql.gz"] != "two" {
		t.Errorf("records: %v", r)
	}
	if got := pgConnect(`x' host=evil`); got != `\connect -reuse-previous=on 'dbname=\'x\\\' host=evil\''`+"\n" {
		t.Errorf("connect: %q", got)
	}
}

// What another server sends is never this server's own backup, whatever it says.
func TestReceivedIsNotOwn(t *testing.T) {
	dir := t.TempDir()
	m := &dbManager{cfg: &Config{path: filepath.Join(dir, "config"), VPSID: "here"}, recv: map[string]*dbIncoming{}}
	in := &dbIncoming{from: "100.64.0.9", dir: dir, timer: time.NewTimer(time.Minute)}
	m.recv["tok"] = in
	send := func(method, body string) int {
		r := httptest.NewRequest(method, shared.DBReceivePath+"tok", strings.NewReader(body))
		r.RemoteAddr = "100.64.0.9:1"
		w := httptest.NewRecorder()
		m.receive(w, r)
		return w.Code
	}
	sum := sha256.Sum256([]byte("x"))
	if c := send("PUT", "x"); c != 204 {
		t.Fatal(c)
	}
	if c := send("POST", `{"file":"shop_2026-01-01_120000.sql.gz","database":"shop","vps_id":"here","sha256":"`+hex.EncodeToString(sum[:])+`"}`); c != 200 {
		t.Fatal(c)
	}
	p := filepath.Join(dir, "shop_2026-01-01_120000.sql.gz")
	b, ok := readMeta(p)
	if !ok || m.own(p, b) {
		t.Fatalf("read %v, own %v", ok, m.own(p, b))
	}
	// One noted by an older version still names the server it is from.
	m.record(p, b.SHA256)
	if !m.own(p, b) {
		t.Fatal("a backup made here is not own")
	}
	if b.VPSID = "there"; m.own(p, b) {
		t.Fatal("an old note of a received backup counts")
	}
}

func TestDataDirIsNoBackupDir(t *testing.T) {
	dir := t.TempDir()
	m := &dbManager{cfg: &Config{path: filepath.Join(dir, "config")}}
	data := filepath.Join(dir, "mysql")
	if err := os.Mkdir(data, 0o700); err != nil {
		t.Fatal(err)
	}
	m.noteDataDir(data + "/")
	if _, err := m.backupDir(data + "/backups"); err == nil {
		t.Fatal("a folder in a database's data was taken")
	}
	if _, err := os.Stat(data + "/backups"); err == nil {
		t.Fatal("and made")
	}
	if _, err := m.backupDir(dir + "/mysql-backups"); err != nil {
		t.Fatal(err)
	}
}

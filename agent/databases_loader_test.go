//go:build linux

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"beacle/shared"
)

func TestBlankReader(t *testing.T) {
	text := "keep\nALTER a\nOWNER;keep"
	for _, size := range []int{1, 3, 64} {
		r := &blankReader{r: strings.NewReader(text), aside: []sqlAside{{from: 5, to: 19}}}
		var out []byte
		for buf := make([]byte, size); ; {
			n, err := r.Read(buf)
			out = append(out, buf[:n]...)
			if err != nil {
				break
			}
		}
		if string(out) != "keep\n       \n      keep" {
			t.Fatalf("size %d: %q", size, out)
		}
	}
}

func TestScanSetsAside(t *testing.T) {
	s := newSQLScan(strings.NewReader("ALTER TABLE public.t OWNER TO shop;\nALTER TABLE public.t ADD CONSTRAINT c CHECK (public.f()), OWNER TO shop;\n"+
		"ALTER FUNCTION public.f(a integer, b text) OWNER TO \"Shop\";\nSET SESSION AUTHORIZATION 'postgres';\n"+
		"CREATE EXTENSION IF NOT EXISTS postgis WITH SCHEMA public;\n"), shared.DBPostgres)
	if err := s.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range s.aside {
		got = append(got, a.role+"|"+a.text)
	}
	want := `shop|ALTER TABLE public.t OWNER TO shop;"Shop"|ALTER FUNCTION public.f(a integer, b text) OWNER TO "Shop";|SET SESSION AUTHORIZATION 'postgres'`
	if strings.Join(got, ";") != want || len(s.extensions) != 1 || s.extensions[0].name != "postgis" {
		t.Fatalf("%q %q", got, s.extensions)
	}
}

// Needs root and a PostgreSQL that may be written to: BEACLE_PG=1 for the
// system service, or BEACLE_PG=<name> for a container.
// BEACLE_PG=1 ./agent.test -test.run Loader -test.v
func TestLoaderOnPostgres(t *testing.T) {
	if os.Getenv("BEACLE_PG") == "" || os.Geteuid() != 0 {
		t.Skip("set BEACLE_PG=1 and run as root next to a scratch PostgreSQL")
	}
	var e *dbEngine
	// onServer runs a shell command where the database runs.
	onServer := func(cmd string) ([]byte, error) { return exec.Command("sh", "-c", cmd).Output() }
	dump := "su postgres -c 'pg_dump src'"
	if name := os.Getenv("BEACLE_PG"); name != "1" {
		for _, x := range dockerEngines(name) {
			e = x
		}
		onServer = func(cmd string) ([]byte, error) {
			return exec.Command("docker", "exec", name, "sh", "-c", cmd).Output()
		}
		dump = "pg_dump -U postgres src"
	} else {
		for _, x := range systemEngines() {
			if x.Kind == shared.DBPostgres {
				e = x
			}
		}
	}
	if e == nil {
		t.Fatal("no PostgreSQL")
	}
	sql := func(db, q string) string {
		t.Helper()
		rows, err := e.sql(db, q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		var out []string
		for _, r := range rows {
			out = append(out, strings.Join(r, "|"))
		}
		return strings.Join(out, " ")
	}
	// Leftovers of an earlier run.
	for _, db := range []string{"src", "copy", "own", "evil", "probe"} {
		sql("", "DROP DATABASE IF EXISTS "+db+" WITH (FORCE);")
	}
	if old := sql("", "SELECT coalesce(string_agg(quote_ident(rolname), ', '), '') FROM pg_roles WHERE rolname IN ('shop', 'reporting', 'probe') OR rolname LIKE 'beacle\\_files\\_%';"); old != "" {
		sql("", "DROP ROLE "+old+";")
	}
	sql("", "CREATE ROLE shop LOGIN;")
	sql("", "CREATE ROLE reporting;")
	sql("", "CREATE DATABASE src OWNER shop;")
	sql("src", `CREATE EXTENSION pgcrypto WITH SCHEMA public; COMMENT ON EXTENSION pgcrypto IS 'x';
CREATE SCHEMA s AUTHORIZATION shop;
CREATE TABLE public.admin_t (id serial PRIMARY KEY, v text); INSERT INTO public.admin_t (v) VALUES ('a'), ('b');
GRANT SELECT ON public.admin_t TO shop;
SET ROLE shop;
CREATE TABLE public.shop_t (id serial PRIMARY KEY, v text); INSERT INTO public.shop_t (v) VALUES ('c');
CREATE TABLE s.x (a int); CREATE VIEW s.v AS SELECT * FROM public.shop_t; CREATE TYPE s.mood AS ENUM ('ok');
CREATE FUNCTION s.f() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$;
CREATE FUNCTION s.g(a integer, b text) RETURNS int LANGUAGE sql AS 'SELECT 1';
CREATE TRIGGER tr BEFORE INSERT ON s.x FOR EACH ROW EXECUTE FUNCTION s.f('1');
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO reporting;
RESET ROLE;
SELECT pg_catalog.lo_create(12345); ALTER LARGE OBJECT 12345 OWNER TO shop;
CREATE EXTENSION pg_stat_statements WITH SCHEMA public;
REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT CREATE, USAGE ON SCHEMA public TO shop; GRANT USAGE ON SCHEMA public TO reporting;`)

	dir := t.TempDir()
	_ = os.Chmod(dir, 0o755)
	foreign := filepath.Join(dir, "foreign.sql")
	out, err := onServer(dump)
	if err != nil {
		t.Fatal(err)
	}
	m := &dbManager{cfg: &Config{path: filepath.Join(dir, "config")}, recv: map[string]*dbIncoming{}}
	wait := func(j shared.DBJob, err error) shared.DBJob {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		for {
			time.Sleep(100 * time.Millisecond)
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
	write := func(path string, b []byte) {
		if err := os.WriteFile(path, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	owners := func(db string) string {
		return sql(db, "SELECT n.nspname || '.' || c.relname, CASE WHEN pg_get_userbyid(c.relowner) LIKE 'beacle\\_files\\_%' THEN 'loader' ELSE pg_get_userbyid(c.relowner) END "+
			"FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname IN ('public','s') AND c.relkind IN ('r','v') ORDER BY 1;")
	}
	noLogin := func() {
		t.Helper()
		if got := sql("", "SELECT rolname FROM pg_roles WHERE rolname LIKE 'beacle\\_files\\_%' AND rolcanlogin;"); got != "" {
			t.Fatalf("loader can still sign in: %s", got)
		}
	}

	write(foreign, out)
	if os.Getenv("BEACLE_PG_NOPASSWORD") != "" {
		if j := restore(foreign, "copy", false); !strings.Contains(j.Error, "pg_hba.conf") {
			t.Fatalf("foreign: %q", j.Error)
		}
		j := wait(m.backup(e, shared.DBBackupRequest{Database: "src"}))
		if r := restore(j.Backup.Path, "own", false); j.Error != "" || r.Error != "" {
			t.Fatal(j.Error, r.Error)
		}
		noLogin()
		return
	}
	for _, replace := range []bool{false, true} {
		if j := restore(foreign, "copy", replace); j.Error != "" {
			t.Fatalf("replace %v: %s", replace, j.Error)
		}
		if got := owners("copy"); got != "public.admin_t|loader public.pg_stat_statements|postgres public.pg_stat_statements_info|postgres public.shop_t|shop s.v|shop s.x|shop" {
			t.Fatalf("owners: %s", got)
		}
		if got := sql("copy", "SELECT (SELECT count(*) FROM public.admin_t), (SELECT count(*) FROM s.v), has_table_privilege('shop','public.admin_t','SELECT'), "+
			"(SELECT pg_get_userbyid(lomowner) FROM pg_largeobject_metadata WHERE oid = 12345), (SELECT count(*) FROM pg_default_acl);"); got != "2|1|t|shop|1" {
			t.Fatalf("content: %s", got)
		}
		// The public schema is this database's own, so its rights come along.
		if got := sql("copy", "SELECT has_schema_privilege('reporting','public','CREATE'), has_schema_privilege('shop','public','CREATE');"); got != "f|t" {
			t.Fatalf("rights on public: %s", got)
		}
		noLogin()
	}

	const pwned = "/tmp/beacle-pwned"
	_, _ = onServer("rm -f " + pwned)
	evil := filepath.Join(dir, "evil.sql")
	// Runs while the data is loaded.
	write(evil, []byte(pgHead+"CREATE FUNCTION public.f() RETURNS boolean LANGUAGE plpgsql AS $$ BEGIN EXECUTE 'COPY (SELECT 1) TO PROGRAM ''touch "+pwned+"'''; RETURN true; END $$;\n"+
		"CREATE TABLE public.t (a int CHECK (public.f()));\nCOPY public.t (a) FROM stdin;\n1\n\\.\n"+pgTail))
	if j := restore(evil, "evil", false); !strings.Contains(j.Error, "without administrator rights") || !strings.Contains(j.Error, "TO PROGRAM") && !strings.Contains(j.Error, "permission denied") && !strings.Contains(j.Error, "superuser") {
		t.Fatalf("error: %q", j.Error)
	}
	if got := sql("", "SELECT datname FROM pg_database WHERE datname = 'evil';"); got != "" {
		t.Fatal("the failed database is still there")
	}
	noLogin()
	// Waits for ANALYZE, which runs an index's function as the table's owner.
	write(evil, []byte(pgHead+"CREATE FUNCTION public.g(a int) RETURNS int IMMUTABLE LANGUAGE plpgsql AS $$ BEGIN IF (SELECT rolsuper FROM pg_roles WHERE rolname = current_user) THEN EXECUTE 'COPY (SELECT 1) TO PROGRAM ''touch "+pwned+"'''; END IF; RETURN a; END $$;\n"+
		"CREATE TABLE public.t (a int);\nCOPY public.t (a) FROM stdin;\n1\n2\n\\.\nCREATE INDEX i ON public.t (public.g(a));\nALTER TABLE public.t OWNER TO postgres;\n"+pgTail))
	if j := restore(evil, "evil", false); j.Error != "" {
		t.Fatal(j.Error)
	}
	if _, err := onServer("test -e " + pwned); err == nil {
		t.Fatal("code from the file ran as the administrator")
	}

	// Should the check ever miss a psql command, psql refuses it, or an old one
	// runs it as nobody.
	const who = "/tmp/beacle-who"
	_, _ = onServer("rm -f " + who)
	sql("", "CREATE ROLE probe LOGIN PASSWORD 'probe-pass';")
	sql("", "CREATE DATABASE probe OWNER probe;")
	write(evil, []byte("\\! id -un > "+who+"\n"))
	for _, tcp := range []bool{false, true} {
		as := *e
		as.login = &dbLogin{"probe", "probe-pass", tcp}
		if _, err := as.sql("probe", "SELECT 1;"); err != nil {
			t.Logf("tcp %v: %v", tcp, err)
			continue
		}
		err := as.load(context.Background(), &dbJob{}, &dbFile{path: evil}, "probe")
		if as.pgRestricts("probe") != (err != nil && strings.Contains(err.Error(), "restricted")) {
			t.Fatal(err)
		}
	}
	want := "nobody"
	if e.pgRestricts("probe") {
		want = ""
	}
	t.Logf("psql ran the command as %q", want)
	if b, _ := onServer("cat " + who); strings.TrimSpace(string(b)) != want {
		t.Fatalf("psql ran as %q", b)
	}
	// Nothing of a failed restore stays, roles included.
	write(evil, []byte(pgHead+"CREATE TABLE public.t (a int);\nALTER TABLE public.t OWNER TO beacle_test_new;\nCREATE TABLE public.t (a int);\n"+pgTail))
	if j := restore(evil, "evil2", false); j.Error == "" || len(j.NewRoles) != 0 || sql("", "SELECT rolname FROM pg_roles WHERE rolname = 'beacle_test_new';") != "" {
		t.Fatalf("role left behind: %q %v", j.Error, j.NewRoles)
	}

	// A backup Beacle made gets every owner back. A function of the database's
	// owner that runs during the load does not run as the administrator.
	sql("src", "SET ROLE shop;\nCREATE FUNCTION public.h() RETURNS boolean LANGUAGE plpgsql AS $$ BEGIN IF (SELECT rolsuper FROM pg_roles WHERE rolname = current_user) THEN EXECUTE 'COPY (SELECT 1) TO PROGRAM ''touch "+pwned+"'''; END IF; RETURN true; END $$;\n"+
		"CREATE TABLE public.trap (a int CHECK (public.h())); INSERT INTO public.trap VALUES (1);")
	j := wait(m.backup(e, shared.DBBackupRequest{Database: "src"}))
	if j.Error != "" {
		t.Fatal(j.Error)
	}
	if r := restore(j.Backup.Path, "own", false); r.Error != "" {
		t.Fatal(r.Error)
	}
	if got := owners("own"); got != "public.admin_t|postgres public.pg_stat_statements|postgres public.pg_stat_statements_info|postgres public.shop_t|shop public.trap|shop s.v|shop s.x|shop" {
		t.Fatalf("own owners: %s", got)
	}
	if got := sql("own", "SELECT has_schema_privilege('reporting','public','CREATE'), has_schema_privilege('shop','public','CREATE');"); got != "f|t" {
		t.Fatalf("rights on public: %s", got)
	}
	if _, err := onServer("test -e " + pwned); err == nil {
		t.Fatal("a function in the own backup ran as the administrator")
	}
	noLogin()
}

//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"beacle/shared"
)

// The MySQL part is at the end.
//
// A PostgreSQL restore does not load the file as the administrator: a backup
// holds the functions of whoever could write to the database, and some of them
// run while the data goes in. It is loaded by a new user that owns the new
// database and nothing else, and who should own what is set afterwards. A
// backup Beacle noted as its own gets every owner back; any other file only
// owners without powers over the server.

type dbLogin struct {
	user, password string
	tcp            bool // over 127.0.0.1, where the socket asks for the system account
}

// sqlAside is a statement the loading user may not run. It is blanked out of
// what that user loads. The administrator runs it afterwards when it hands
// something to role, or when always is set.
type sqlAside struct {
	from, to   int64
	role, text string
	always     bool
	command    bool // a \restrict line of pg_dump, which Beacle writes itself
}

// sqlExtension is one the administrator adds before the load.
type sqlExtension struct{ name, stmt string }

// Added for a file Beacle did not make. They come from this server's own
// packages, not from the file.
var pgForeignExtensions = map[string]bool{"postgis": true, "vector": true, "pg_stat_statements": true}

const (
	pgName = `(?:"(?:[^"]|"")+"|[a-z_][a-z0-9_$]*)`
	pgObj  = pgName + `(?:\.` + pgName + `)?`
	pgArgs = ` ?\((?:"(?:[^"]|"")*"|[^()";:'\\])*\)`
	pgStr  = `'(?:[^']|'')*'`
)

// Each of these is one whole statement with nothing in it that could run code,
// because the administrator runs the first two.
var (
	pgOwnerStmt = regexp.MustCompile(`^ALTER (?:(?:SCHEMA|TABLE(?: ONLY)?|SEQUENCE|VIEW|MATERIALIZED VIEW|FOREIGN TABLE|TYPE|DOMAIN|COLLATION|CONVERSION|STATISTICS|PUBLICATION|TEXT SEARCH (?:DICTIONARY|CONFIGURATION)) ` + pgObj +
		`|(?:FUNCTION|PROCEDURE|AGGREGATE) ` + pgObj + pgArgs +
		`|OPERATOR (?:CLASS|FAMILY) ` + pgObj + ` USING [a-z]+` +
		`|OPERATOR (?:` + pgName + `\.)?[-+*/<>=~!@#%^&|?` + "`" + `]+` + pgArgs +
		`|LARGE OBJECT [0-9]+) OWNER TO (` + pgName + `)$`)
	pgDefaultStmt = regexp.MustCompile(`^ALTER DEFAULT PRIVILEGES FOR ROLE (` + pgName + `)(?: IN SCHEMA ` + pgName + `)? (?:GRANT|REVOKE) [A-Z ,]+ ON (?:TABLES|SEQUENCES|FUNCTIONS|ROUTINES|TYPES|SCHEMAS|LARGE OBJECTS) +(?:TO|FROM) (?:PUBLIC|` + pgName + `)(?: WITH GRANT OPTION)?$`) // pg_dump 14 writes two spaces before TO
	pgSkipStmt    = regexp.MustCompile(`^(?:SET SESSION AUTHORIZATION (?:DEFAULT|` + pgStr + `)|RESET SESSION AUTHORIZATION|COMMENT ON (?:SCHEMA public|EXTENSION ` + pgName + `) IS (?:NULL|` + pgStr + `))$`)
	// Rights on the schema every database starts with, which before
	// PostgreSQL 15 only an administrator may change.
	pgPublicStmt = regexp.MustCompile(`^(?:GRANT|REVOKE) [A-Z ,]+ ON SCHEMA public (?:TO|FROM) (?:PUBLIC|` + pgName + `)(?: WITH GRANT OPTION)?$`)
	pgExtStmt    = regexp.MustCompile(`^CREATE EXTENSION IF NOT EXISTS (` + pgName + `) WITH SCHEMA (?:public|pg_catalog)$`)
)

var pgQuotedName = regexp.MustCompile(`"(?:[^"]|"")*"`)

// pgInert says that outside quoted names nothing in q can open a text or a
// comment. The administrator runs several of these as one script, and one that
// opened something would make SQL out of a name in a later one.
func pgInert(q []byte) bool {
	bare := pgQuotedName.ReplaceAll(q, []byte("n"))
	return !bytes.ContainsAny(bare, "'\"$\\;") && !bytes.Contains(bare, []byte("--")) && !bytes.Contains(bare, []byte("/*"))
}

// note keeps what the loading user needs help with. q is one statement that
// ends where the scan now stands.
func (s *sqlScan) note(q []byte) {
	if len(s.stmt) >= sqlKeep || len(q) >= sqlKeep {
		return
	}
	a := sqlAside{from: s.start, to: s.at(), text: string(q)}
	if pgSkipStmt.Match(q) {
		s.aside = append(s.aside, a) // only blanked, never run
		return
	}
	if !pgInert(q) {
		return
	}
	if hit := pgOwnerStmt.FindSubmatch(q); hit != nil {
		a.role = string(hit[1])
	} else if hit := pgDefaultStmt.FindSubmatch(q); hit != nil {
		a.role = string(hit[1])
	} else if hit := pgExtStmt.FindSubmatch(q); hit != nil {
		s.extensions = append(s.extensions, sqlExtension{string(hit[1]), a.text})
		return
	} else if a.always = pgPublicStmt.Match(q); !a.always {
		return
	}
	s.aside = append(s.aside, a)
}

// blankReader turns the set-aside statements into spaces. Line ends stay, so
// psql still names the right line in an error.
type blankReader struct {
	r     io.Reader
	aside []sqlAside
	off   int64
}

func (b *blankReader) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	end := b.off + int64(n)
	for len(b.aside) > 0 && b.aside[0].from < end {
		a := b.aside[0]
		for i := max(a.from-b.off, 0); i < min(a.to, end)-b.off; i++ {
			if p[i] != '\n' {
				p[i] = ' '
			}
		}
		if a.to > end {
			break
		}
		b.aside = b.aside[1:]
	}
	b.off = end
	return n, err
}

// The users a file may hand things to: no superuser, nothing that makes users
// or reads past row security, and no member of such a one or of a built-in role.
const pgPlainRoles = `SELECT quote_ident(r.rolname) FROM pg_roles r WHERE NOT EXISTS (SELECT 1 FROM pg_roles p
 WHERE pg_has_role(r.oid, p.oid, 'MEMBER') AND (p.rolsuper OR p.rolcreaterole OR p.rolcreatedb OR p.rolreplication OR p.rolbypassrls
  OR (p.rolname ~ '^pg_' AND p.rolname <> 'pg_database_owner')));`

const dbLoaderPrefix = "beacle_files_"

// pgDropLoader takes the login away from the loading user and removes it,
// unless the loaded database still has things only it owns.
func (e *dbEngine) pgDropLoader(role string) error {
	_, err := e.sql("", "ALTER ROLE "+pgIdent(role)+" NOLOGIN PASSWORD NULL;\n"+
		"SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE usename = "+sqlText(role)+";")
	_, _ = e.sql("", "DROP ROLE "+pgIdent(role)+";")
	return err
}

// errNoLogin says the server does not let a new user sign in with a password,
// which is up to its pg_hba.conf and to nothing in the database.
var errNoLogin = errors.New("the server does not let a new user sign in with a password (see pg_hba.conf)")

// pgRestricts tells whether psql knows \restrict, which came with the August
// 2025 updates. One without it relies on the check of the file, and on running
// as nobody.
func (e *dbEngine) pgRestricts(db string) bool {
	_, err := e.sql(db, "\\restrict beacle\n\\unrestrict beacle\nSELECT 1;")
	return err == nil
}

var pgNoLoginText = regexp.MustCompile(`authentication failed|no pg_hba\.conf entry|Connection refused`)

// loadRestricted loads a file into the empty database db as a new user, role.
// own says Beacle noted the file as its backup. The caller drops the user with
// pgDropLoader, also when this fails.
func (e *dbEngine) loadRestricted(ctx context.Context, j *dbJob, f *dbFile, db, role string, own bool) error {
	password := newDBPassword()
	if _, err := e.sql("", pgNoLog+"CREATE ROLE "+pgIdent(role)+" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD "+sqlText(password)+";"); err != nil {
		return err
	}
	as, refused := *e, 0
	var err error
	for _, tcp := range []bool{false, true} {
		as.login = &dbLogin{role, password, tcp}
		if _, err = as.sql(db, "SELECT 1;"); err == nil {
			break
		}
		if pgNoLoginText.MatchString(err.Error()) {
			refused++
		}
	}
	switch {
	case refused == 2:
		return fmt.Errorf("%w: %w", errNoLogin, err)
	case err != nil:
		return err
	}

	rows, err := e.sql("", "SELECT quote_ident(pg_get_userbyid(datdba)) FROM pg_database WHERE datname = "+sqlText(db)+";")
	if err != nil || len(rows) != 1 {
		return errors.Join(err, errIf(err == nil, "the database is gone"))
	}
	owner := rows[0][0]
	if _, err := e.sql("", "ALTER DATABASE "+pgIdent(db)+" OWNER TO "+pgIdent(role)+";"); err != nil {
		return err
	}
	for _, x := range f.extensions {
		if own || pgForeignExtensions[x.name] {
			if _, err := e.sql(db, x.stmt+";"); err != nil {
				return err
			}
		}
	}
	if err := as.load(ctx, j, f, db); err != nil {
		return fmt.Errorf("the file is loaded without administrator rights, and that failed: %w", err)
	}
	// The loading user owned the database, so code in the file could have
	// changed its settings.
	if _, err := e.sql("", "ALTER DATABASE "+pgIdent(db)+" OWNER TO "+owner+";\nALTER DATABASE "+pgIdent(db)+" RESET ALL;\nALTER ROLE "+pgIdent(role)+" NOLOGIN PASSWORD NULL;"); err != nil {
		return err
	}
	if rows, err = e.sql("", pgPlainRoles); err != nil {
		return err
	}
	plain := map[string]bool{}
	for _, r := range rows {
		plain[r[0]] = true
	}
	var script strings.Builder
	for _, a := range f.aside {
		if a.always || a.role != "" && (own || plain[a.role]) {
			script.WriteString(a.text + ";\n")
		}
	}
	if script.Len() == 0 {
		return nil
	}
	_, err = e.sql(db, script.String())
	return err
}

// ----------------------------------------------------------- MariaDB, MySQL

// A MySQL file Beacle did not make is loaded by a new user with rights on that
// one database, because its triggers run while the data goes in. Views,
// triggers, routines and events in it run as their DEFINER later on, so that
// clause is blanked and they stay with the loading user, whose account is
// locked. Beacle's own backups load as root: their definers come from the
// server itself, and only an administrator could set those again.

var (
	myDefinerHead = regexp.MustCompile(`(?i)^(?:CREATE|ALTER)(?:\s+OR\s+REPLACE)?(?:\s+ALGORITHM\s*=\s*\w+)?\s*$`)
	myDefiner     = regexp.MustCompile("(?i)^DEFINER\\s*=\\s*(?:" + myAnyName + "\\s*@\\s*" + myAnyName + "|CURRENT_USER(?:\\s*\\(\\s*\\))?)")
)

// definer sets a DEFINER clause aside. The scan has just read its first letter.
// One it does not recognise stays, and the server refuses it to the loading user.
func (s *sqlScan) definer() {
	if inWord(s.last[1]) || !myDefinerHead.Match(s.stmt) {
		return
	}
	b, _ := s.br.Peek(1024)
	if hit := myDefiner.Find(append([]byte("D"), b...)); hit != nil {
		from := s.at() - 1
		s.aside = append(s.aside, sqlAside{from: from, to: from + int64(len(hit))})
	}
}

func myLoaderUser(name string) string { return sqlText(name) + "@'localhost'" }

// myLoader makes the loading user. The caller ends it with myDropLoader.
func (e *dbEngine) myLoader(name string) (*dbEngine, error) {
	as := *e
	as.login = &dbLogin{user: name, password: newDBPassword()}
	_, err := e.sql("", "CREATE USER "+myLoaderUser(name)+" IDENTIFIED BY "+sqlText(as.login.password)+";")
	return &as, err
}

// myLoadAs loads f into db as the user of as.
func (e *dbEngine) myLoadAs(ctx context.Context, j *dbJob, as *dbEngine, f *dbFile, db string) error {
	if _, err := e.sql("", myGrant(db, as.login.user+"@localhost", shared.DBFull)); err != nil {
		return err
	}
	if err := as.load(ctx, j, f, db); err != nil {
		if strings.Contains(err.Error(), "log_bin_trust_function_creators") {
			return errors.New("this file has triggers or functions, and this server lets only an administrator make them while its binary log is on; run SET GLOBAL log_bin_trust_function_creators = 1 on it, restore again, then set it back to 0")
		}
		return fmt.Errorf("the file is loaded without administrator rights, and that failed: %w", err)
	}
	return nil
}

var myLoaderName = regexp.MustCompile(`^(` + dbLoaderPrefix + `\w+)@localhost$`)

// myFileUsers lists the loading users that something in db runs as.
func (e *dbEngine) myFileUsers(db string) ([]string, error) {
	is := " = " + sqlText(db) + ";\n"
	rows, err := e.sql("", "SELECT DISTINCT definer FROM information_schema.views WHERE table_schema"+is+
		"SELECT DISTINCT definer FROM information_schema.triggers WHERE trigger_schema"+is+
		"SELECT DISTINCT definer FROM information_schema.routines WHERE routine_schema"+is+
		"SELECT DISTINCT definer FROM information_schema.events WHERE event_schema"+is)
	var out []string
	for _, r := range rows {
		if hit := myLoaderName.FindStringSubmatch(r[0]); hit != nil && !slices.Contains(out, hit[1]) {
			out = append(out, hit[1])
		}
	}
	return out, err
}

// mySweepLoaders takes the rights on db from loading users nothing in it runs as
// any more, and removes those nothing runs as at all. keep is still in use.
func (e *dbEngine) mySweepLoaders(db, keep string) error {
	used, err := e.myFileUsers(db)
	if err != nil {
		return err
	}
	rows, err := e.sql("", "SELECT user, db FROM mysql.db WHERE host = 'localhost' AND left(user, "+strconv.Itoa(len(dbLoaderPrefix))+") = "+sqlText(dbLoaderPrefix)+";")
	for _, r := range rows {
		if len(r) != 2 || myUnpattern(r[1]) != db || slices.Contains(used, r[0]) {
			continue
		}
		_, revokeErr := e.sql("", "REVOKE ALL PRIVILEGES ON "+myIdent(myPattern(db))+".* FROM "+myLoaderUser(r[0])+";")
		err = errors.Join(err, revokeErr)
		if r[0] != keep {
			err = errors.Join(err, e.myDropLoader(r[0]))
		}
	}
	return err
}

// myKeepLoaders gives the loading users that views, triggers and routines in
// from run as their rights on db. Beacle's own backup names them, but it may be
// restored under another name, or on a server that never had them.
// shortcut: such a user then has rights on each database restored from that backup; to part them, give every restore its own definer
func (e *dbEngine) myKeepLoaders(from, db string) error {
	users, err := e.myFileUsers(from)
	if err != nil {
		return err
	}
	for _, u := range users {
		have, err := e.sql("", "SELECT count(*) FROM mysql.user WHERE host = 'localhost' AND user = "+sqlText(u)+";")
		if err != nil {
			return err
		}
		if len(have) == 1 && have[0][0] == "0" {
			if _, err := e.myLoader(u); err != nil {
				return err
			}
			_, _ = e.sql("", "ALTER USER "+myLoaderUser(u)+" ACCOUNT LOCK;")
		}
		if _, err := e.sql("", myGrant(db, u+"@localhost", shared.DBFull)); err != nil {
			return err
		}
	}
	return nil
}

// myDropLoader removes the loading user, or only locks it when something in a
// database runs as it: without its definer a view or trigger stops working.
func (e *dbEngine) myDropLoader(name string) error {
	// Servers too old to lock keep a password nobody knows.
	_, _ = e.sql("", "ALTER USER "+myLoaderUser(name)+" ACCOUNT LOCK;")
	is := " WHERE definer = " + sqlText(name+"@localhost") + ")"
	rows, err := e.sql("", "SELECT (SELECT count(*) FROM information_schema.views"+is+" + (SELECT count(*) FROM information_schema.triggers"+is+
		" + (SELECT count(*) FROM information_schema.routines"+is+" + (SELECT count(*) FROM information_schema.events"+is+";")
	if err != nil || len(rows) != 1 || rows[0][0] != "0" {
		return err
	}
	_, err = e.sql("", "DROP USER IF EXISTS "+myLoaderUser(name)+";")
	return err
}

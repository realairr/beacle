//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// A PostgreSQL file Beacle did not make is not loaded as the administrator:
// what a trigger, a default or a function in it does cannot be read off the
// text. It is loaded by a new user that owns the new database and nothing
// else. Who should own what is set afterwards, and only for users without
// powers over the server.

type dbLogin struct {
	user, password string
	tcp            bool // over 127.0.0.1, where the socket asks for the system account
}

// sqlAside is a statement the loading user may not run. It is blanked out of
// what that user loads; with a role the administrator runs it afterwards.
type sqlAside struct {
	from, to   int64
	role, text string
}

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
	// Extensions only an administrator may add. They come from this server's
	// own packages, not from the file.
	pgTrustStmt = regexp.MustCompile(`^CREATE EXTENSION IF NOT EXISTS (postgis|vector|pg_stat_statements) WITH SCHEMA public$`)
)

// note keeps what the loading user needs help with. q is one statement that
// ends where the scan now stands.
func (s *sqlScan) note(q []byte) {
	if len(s.stmt) >= sqlKeep || len(q) >= sqlKeep {
		return
	}
	a := sqlAside{from: s.start, to: s.at(), text: string(q)}
	if hit := pgOwnerStmt.FindSubmatch(q); hit != nil {
		a.role = string(hit[1])
	} else if hit := pgDefaultStmt.FindSubmatch(q); hit != nil {
		a.role = string(hit[1])
	} else if hit := pgTrustStmt.FindSubmatch(q); hit != nil {
		s.extensions = append(s.extensions, string(hit[1]))
		return
	} else if !pgSkipStmt.Match(q) {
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
 WHERE pg_has_role(r.oid, p.oid, 'MEMBER') AND (p.rolsuper OR p.rolcreaterole OR p.rolreplication OR p.rolbypassrls
  OR (p.rolname ~ '^pg_' AND p.rolname <> 'pg_database_owner')));`

const pgLoaderPrefix = "beacle_files_"

// pgDropLoader takes the login away from the loading user and removes it,
// unless the loaded database still has things only it owns.
func (e *dbEngine) pgDropLoader(role string) error {
	_, err := e.sql("", "ALTER ROLE "+pgIdent(role)+" NOLOGIN PASSWORD NULL;")
	_, _ = e.sql("", "DROP ROLE "+pgIdent(role)+";")
	return err
}

// loadForeign loads a file into the empty database db as a new user, role.
// The caller drops that user with pgDropLoader, also when this fails.
func (e *dbEngine) loadForeign(ctx context.Context, j *dbJob, f *dbFile, db, role string) error {
	rows, err := e.sql("", "SELECT quote_ident(pg_get_userbyid(datdba)) FROM pg_database WHERE datname = "+sqlText(db)+";")
	if err != nil || len(rows) != 1 {
		return errors.Join(err, errIf(err == nil, "the database is gone"))
	}
	owner, password := rows[0][0], newDBPassword()
	if _, err := e.sql("", pgNoLog+"CREATE ROLE "+pgIdent(role)+" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD "+sqlText(password)+";\n"+
		"ALTER DATABASE "+pgIdent(db)+" OWNER TO "+pgIdent(role)+";"); err != nil {
		return err
	}
	for _, x := range f.extensions {
		if _, err := e.sql(db, "CREATE EXTENSION IF NOT EXISTS "+x+" WITH SCHEMA public;"); err != nil {
			return err
		}
	}
	as := *e
	for _, tcp := range []bool{false, true} {
		as.login = &dbLogin{role, password, tcp}
		if _, err = as.sql(db, "SELECT 1;"); err == nil {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("Beacle did not make this file, so it loads it as a new user without administrator rights, and the server did not let that user sign in with a password (see pg_hba.conf): %w", err)
	}
	if err := as.load(ctx, j, f, db); err != nil {
		return fmt.Errorf("Beacle did not make this file, so it was loaded without administrator rights: %w", err)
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
		if plain[a.role] {
			script.WriteString(a.text + ";\n")
		}
	}
	if script.Len() == 0 {
		return nil
	}
	_, err = e.sql(db, script.String())
	return err
}

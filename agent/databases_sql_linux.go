//go:build linux

package main

import (
	"strings"

	"beacle/shared"
)

// Summary queries return: version, number of databases, data directory, port,
// listening addresses.
const pgSummary = `SELECT current_setting('server_version'),
 (SELECT count(*) FROM pg_database WHERE NOT datistemplate AND datname <> 'postgres'),
 current_setting('data_directory'), current_setting('port'), current_setting('listen_addresses');`

const mySystemDBs = `('mysql','information_schema','performance_schema','sys')`

const mySummary = `SELECT @@version, (SELECT count(*) FROM information_schema.schemata WHERE schema_name NOT IN ` + mySystemDBs + `),
 @@datadir, @@port, IF(@@skip_networking, '', @@bind_address);`

// ------------------------------------------------------------- PostgreSQL

// pgNoLog keeps a new password out of the server log.
const pgNoLog = "SET log_statement = 'none'; SET log_min_duration_statement = -1; SET log_min_error_statement = 'panic';\n"

// pgAccess works out what each user can do in the current database: every
// table readable is "read", every table writable is "full", anything between
// is "custom". Without tables the default privileges decide.
const pgAccess = `WITH t AS (
  SELECT c.oid FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relkind IN ('r','p','v','m','f') AND n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
    AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')
), u AS (
  SELECT oid, rolname FROM pg_roles WHERE rolcanlogin AND NOT rolsuper AND rolname !~ '^pg_'
), a AS (
  SELECT u.rolname, u.oid = d.datdba AS owner,
    (SELECT count(*) FROM t) AS n,
    (SELECT count(*) FROM t WHERE has_table_privilege(u.oid, t.oid, 'SELECT')) AS r,
    (SELECT count(*) FROM t WHERE has_table_privilege(u.oid, t.oid, 'INSERT') AND has_table_privilege(u.oid, t.oid, 'UPDATE') AND has_table_privilege(u.oid, t.oid, 'DELETE')) AS w,
    (SELECT count(*) FROM t WHERE has_table_privilege(u.oid, t.oid, 'INSERT') OR has_table_privilege(u.oid, t.oid, 'UPDATE') OR has_table_privilege(u.oid, t.oid, 'DELETE')) AS w1,
    (SELECT coalesce(string_agg(DISTINCT x.privilege_type, ','), '') FROM pg_default_acl da, aclexplode(da.defaclacl) x WHERE da.defaclobjtype = 'r' AND x.grantee = u.oid) AS def
  FROM u, pg_database d WHERE d.datname = current_database()
)
SELECT current_database(), rolname, CASE
  WHEN owner THEN 'owner'
  WHEN n = 0 AND def LIKE '%INSERT%' THEN 'full'
  WHEN n = 0 AND def LIKE '%SELECT%' THEN 'read'
  WHEN n = 0 OR (r = 0 AND w1 = 0) THEN 'none'
  WHEN r = n AND w = n THEN 'full'
  WHEN r = n AND w1 = 0 THEN 'read'
  ELSE 'custom' END
FROM a;
`

func (e *dbEngine) pgDetail(d *shared.DBDetail) error {
	rows, err := e.sql("", `SELECT 'S', count(*) FILTER (WHERE backend_type = 'client backend' AND pid <> pg_backend_pid()),
 current_setting('max_connections'), extract(epoch FROM now() - pg_postmaster_start_time())::bigint FROM pg_stat_activity;
SELECT 'D', d.datname, pg_database_size(d.oid), pg_get_userbyid(d.datdba),
 (SELECT count(*) FROM pg_stat_activity a WHERE a.datid = d.oid AND a.pid <> pg_backend_pid() AND a.backend_type = 'client backend'), d.datallowconn
 FROM pg_database d WHERE NOT d.datistemplate AND d.datname <> 'postgres' ORDER BY 2;
SELECT 'U', r.rolname, r.rolsuper, (SELECT count(*) FROM pg_stat_activity a WHERE a.usesysid = r.oid AND a.pid <> pg_backend_pid())
 FROM pg_roles r WHERE r.rolcanlogin ORDER BY r.rolsuper, r.rolname;`)
	if err != nil {
		return err
	}
	var script strings.Builder
	for _, r := range rows {
		switch {
		case r[0] == "S" && len(r) == 4:
			d.Connections, d.MaxConnections, d.UptimeSeconds = atoi(r[1]), atoi(r[2]), int64(atoi(r[3]))
		case r[0] == "D" && len(r) == 6:
			d.List = append(d.List, shared.DBDatabase{Name: r[1], SizeBytes: atou(r[2]), Owner: r[3], Connections: atoi(r[4]), Access: []shared.DBGrant{}})
			if r[5] == "t" && dbOldName.MatchString(r[1]) {
				script.WriteString(pgConnect(r[1]) + pgAccess)
			}
		case r[0] == "U" && len(r) == 4:
			d.Users = append(d.Users, shared.DBUser{Name: r[1], System: r[2] == "t", Connections: atoi(r[3]), Access: []shared.DBGrant{}})
		}
	}
	if script.Len() == 0 {
		return nil
	}
	if rows, err = e.sql("", script.String()); err != nil {
		return err
	}
	addGrants(d, grantRows(rows))
	return nil
}

func grantRows(rows [][]string) []shared.DBGrant {
	var out []shared.DBGrant
	for _, r := range rows {
		if len(r) == 3 {
			out = append(out, shared.DBGrant{Database: r[0], User: r[1], Level: r[2]})
		}
	}
	return out
}

// pgGrant sets a user's access in the database it runs in: on what exists and,
// through default privileges, on what its owner and table owners create later.
// shortcut: tables made later by a role that owns nothing yet are not covered; set the access again then
func pgGrant(db, usr, level string) string {
	grants := ""
	// Made up for the call: a name holding a fixed one would end the block
	// early (audit 9ffe86a F-07).
	quote := "$beacle_" + dbRandom(8) + "$"
	switch level {
	case shared.DBRead:
		grants = `
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', s, u);
    EXECUTE format('GRANT SELECT ON ALL TABLES IN SCHEMA %I TO %I', s, u);
    EXECUTE format('GRANT SELECT ON ALL SEQUENCES IN SCHEMA %I TO %I', s, u);
    FOREACH o IN ARRAY owners LOOP
      EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA %I GRANT SELECT ON TABLES TO %I', o, s, u);
      EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA %I GRANT SELECT ON SEQUENCES TO %I', o, s, u);
    END LOOP;`
	case shared.DBFull:
		grants = `
    EXECUTE format('GRANT USAGE, CREATE ON SCHEMA %I TO %I', s, u);
    EXECUTE format('GRANT ALL ON ALL TABLES IN SCHEMA %I TO %I', s, u);
    EXECUTE format('GRANT ALL ON ALL SEQUENCES IN SCHEMA %I TO %I', s, u);
    FOREACH o IN ARRAY owners LOOP
      EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA %I GRANT ALL ON TABLES TO %I', o, s, u);
      EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA %I GRANT ALL ON SEQUENCES TO %I', o, s, u);
    END LOOP;
    EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA %I GRANT ALL ON TABLES TO %I', u, s, owners[1]);
    EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA %I GRANT ALL ON SEQUENCES TO %I', u, s, owners[1]);`
	}
	connect := "GRANT CONNECT ON DATABASE " + pgIdent(db) + " TO " + pgIdent(usr) + ";"
	if level == shared.DBNone {
		connect = ""
	}
	return `BEGIN;
REVOKE ALL ON DATABASE ` + pgIdent(db) + ` FROM ` + pgIdent(usr) + `;
` + connect + `
DO ` + quote + `
DECLARE u name := ` + sqlText(usr) + `; s name; o name; owners name[];
BEGIN
  SELECT array_agg(x ORDER BY first DESC, x) INTO owners FROM (
    SELECT pg_get_userbyid(datdba) AS x, true AS first FROM pg_database WHERE datname = current_database()
    UNION SELECT DISTINCT pg_get_userbyid(c.relowner), false FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace, pg_database d
      WHERE d.datname = current_database() AND c.relowner <> d.datdba AND c.relkind IN ('r','p') AND n.nspname !~ '^pg_' AND n.nspname <> 'information_schema') q
    WHERE x <> u;
  FOR s IN SELECT nspname FROM pg_namespace WHERE nspname !~ '^pg_' AND nspname <> 'information_schema' LOOP
    EXECUTE format('REVOKE ALL ON SCHEMA %I FROM %I', s, u);
    EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA %I FROM %I', s, u);
    EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA %I FROM %I', s, u);
    FOREACH o IN ARRAY owners LOOP
      EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA %I REVOKE ALL ON TABLES FROM %I', o, s, u);
      EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA %I REVOKE ALL ON SEQUENCES FROM %I', o, s, u);
    END LOOP;` + grants + `
  END LOOP;
END ` + quote + `;
COMMIT;
`
}

// ----------------------------------------------------------- MariaDB, MySQL

func (e *dbEngine) myDetail(d *shared.DBDetail) error {
	rows, err := e.sql("", `SELECT 'S', (SELECT count(*) FROM information_schema.processlist WHERE id <> connection_id() AND command <> 'Daemon' AND user NOT IN ('system user','event_scheduler')), @@max_connections,
 (SELECT variable_value FROM `+e.statusTable()+` WHERE variable_name = 'UPTIME');
SELECT 'D', s.schema_name, coalesce((SELECT sum(t.data_length + t.index_length) FROM information_schema.tables t WHERE t.table_schema = s.schema_name), 0),
 (SELECT count(*) FROM information_schema.processlist p WHERE p.db = s.schema_name)
 FROM information_schema.schemata s WHERE s.schema_name NOT IN `+mySystemDBs+` ORDER BY 2;
SELECT 'U', u.user, u.host, (SELECT count(*) FROM information_schema.user_privileges g
   WHERE g.grantee = concat('''', u.user, '''@''', u.host, '''') AND g.privilege_type <> 'USAGE'),
 (SELECT count(*) FROM information_schema.processlist p WHERE p.user = u.user)
 FROM mysql.user u WHERE u.user <> '' AND u.host <> '' ORDER BY 2, 3;
SELECT 'G', db, user, host, select_priv, concat(insert_priv, update_priv, delete_priv, create_priv, drop_priv, alter_priv, index_priv) FROM mysql.db;
SELECT DISTINCT 'T', db, user, host FROM mysql.tables_priv;`)
	if err != nil {
		return err
	}
	var grants []shared.DBGrant
	has := map[[2]string]bool{}
	for _, r := range rows {
		switch {
		case r[0] == "S" && len(r) == 4:
			d.Connections, d.MaxConnections, d.UptimeSeconds = atoi(r[1]), atoi(r[2]), int64(atoi(r[3]))
		case r[0] == "D" && len(r) == 4:
			d.List = append(d.List, shared.DBDatabase{Name: r[1], SizeBytes: atou(r[2]), Connections: atoi(r[3]), Access: []shared.DBGrant{}})
		case r[0] == "U" && len(r) == 5:
			d.Users = append(d.Users, shared.DBUser{Name: myName(r[1], r[2]), System: atoi(r[3]) > 0 || mySystemUser(r[1]), Connections: atoi(r[4]), Access: []shared.DBGrant{}})
		case r[0] == "G" && len(r) == 6:
			g := shared.DBGrant{Database: myUnpattern(r[1]), User: myName(r[2], r[3]), Level: shared.DBCustom}
			if r[4] == "Y" && r[5] == "YYYYYYY" {
				g.Level = shared.DBFull
			} else if r[4] == "Y" && r[5] == "NNNNNNN" {
				g.Level = shared.DBRead
			}
			grants, has[[2]string{g.Database, g.User}] = append(grants, g), true
		case r[0] == "T" && len(r) == 4:
			g := shared.DBGrant{Database: r[1], User: myName(r[2], r[3]), Level: shared.DBCustom}
			if !has[[2]string{g.Database, g.User}] {
				grants = append(grants, g)
			}
		}
	}
	addGrants(d, grants)
	return nil
}

func (e *dbEngine) statusTable() string {
	if e.Name == "MariaDB" {
		return "information_schema.global_status"
	}
	return "performance_schema.global_status"
}

func mySystemUser(u string) bool {
	return u == "root" || u == "PUBLIC" || strings.HasPrefix(u, "mysql.") || strings.HasPrefix(u, "mariadb.") || u == "mysql" || u == "debian-sys-maint" || u == "healthcheck"
}

func myName(usr, host string) string {
	if host == "%" {
		return usr
	}
	return usr + "@" + host
}

func myUser(name string) string {
	usr, host := name, "%"
	if i := strings.LastIndex(name, "@"); i > 0 {
		usr, host = name[:i], name[i+1:]
	}
	return sqlText(usr) + "@" + sqlText(host)
}

// The database in a GRANT is a pattern: _ and % have to be escaped, or a
// grant on my_app would also open myXapp.
func myPattern(db string) string {
	return strings.NewReplacer("_", `\_`, "%", `\%`).Replace(db)
}

func myUnpattern(p string) string {
	// The batch client escapes each backslash once more.
	return strings.NewReplacer(`\\_`, "_", `\\%`, "%", `\_`, "_", `\%`, "%").Replace(p)
}

func myGrant(db, usr, level string) string {
	on := " ON " + myIdent(myPattern(db)) + ".* "
	who := myUser(usr)
	// Revoking rights that are not there is an error; granting them first
	// makes sure they are.
	q := "GRANT SELECT" + on + "TO " + who + "; REVOKE ALL PRIVILEGES" + on + "FROM " + who + ";"
	switch level {
	case shared.DBFull:
		return "GRANT ALL PRIVILEGES" + on + "TO " + who + ";"
	case shared.DBRead:
		return q + "GRANT SELECT, SHOW VIEW" + on + "TO " + who + ";"
	}
	return q
}

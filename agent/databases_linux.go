//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"beacle/shared"
)

// Databases: PostgreSQL and MariaDB/MySQL driven through their own clients,
// logged in the way a local administrator is: peer authentication on a system
// service, the container's own root in Docker. No database password is stored
// or passed on a command line.

type dbEngine struct {
	shared.DBEngine
	dataDir string // on this server, also for a container
	socket string   // system service: unix socket (MySQL) or its directory (PostgreSQL)
	login  *dbLogin // set only to load a file as another user
}

type dbManager struct {
	cfg *Config

	ddl  sync.Mutex // one change of users or databases at a time
	mu   sync.Mutex
	jobs []*dbJob
	recv map[string]*dbIncoming
	// dataDirs are the data folders of the database servers found so far.
	dataDirs []string
}

func newDBManager(cfg *Config) *dbManager {
	m := &dbManager{cfg: cfg, recv: map[string]*dbIncoming{}}
	m.recoverInterrupted()
	return m
}

const (
	dbQueryTimeout = 20 * time.Second
	// Removing the files of a large database can take minutes, and a client that
	// gives up does not stop the server from going on with it.
	dbDropTimeout = 2 * time.Hour
)

// ---------------------------------------------------------------- discovery

var pgSocketDirs = []string{"/run/postgresql", "/var/run/postgresql", "/tmp"}
var mysqlSockets = []string{"/run/mysqld/mysqld.sock", "/var/run/mysqld/mysqld.sock", "/var/lib/mysql/mysql.sock", "/tmp/mysql.sock"}

// isSocket accepts a database's socket. In a folder anyone may write to, like
// /tmp, only one made by a system account counts: any user could otherwise
// pose as a database and be sent what Beacle runs.
func isSocket(p string) bool {
	// Lstat: a link is not a socket, so a link to someone else's socket is
	// refused (audit F-12).
	st, err := os.Lstat(p)
	if err != nil || st.Mode()&os.ModeSocket == 0 {
		return false
	}
	dir, err := os.Stat(filepath.Dir(p))
	return err == nil && (dir.Mode().Perm()&0o002 == 0 || st.Sys().(*syscall.Stat_t).Uid < 1000)
}

// systemEngines lists the engines running outside containers, without asking
// them anything.
func systemEngines() []*dbEngine {
	var out []*dbEngine
	seen := map[string]bool{}
	for _, dir := range pgSocketDirs {
		found, _ := filepath.Glob(dir + "/.s.PGSQL.*")
		for _, s := range found {
			port, err := strconv.Atoi(strings.TrimPrefix(filepath.Base(s), ".s.PGSQL."))
			id := fmt.Sprintf("pg-%d", port)
			if err != nil || seen[id] || !isSocket(s) {
				continue
			}
			seen[id] = true
			out = append(out, &dbEngine{socket: dir, DBEngine: shared.DBEngine{
				ID: id, Kind: shared.DBPostgres, Name: "PostgreSQL", Port: port}})
		}
	}
	for _, s := range mysqlSockets {
		if isSocket(s) {
			out = append(out, &dbEngine{socket: s, DBEngine: shared.DBEngine{
				ID: "mysql", Kind: shared.DBMySQL, Name: "MySQL"}})
			break
		}
	}
	return out
}

type dockerInspect struct {
	Name   string
	Config struct{ Env []string }
	State  struct{ Running bool }
	Mounts []struct{ Source, Destination string }

	NetworkSettings struct {
		Ports map[string][]struct{ HostIp, HostPort string }
	}
}

// dockerEngines looks at the named containers, or at all running ones.
func dockerEngines(names ...string) []*dbEngine {
	if !isSocket("/var/run/docker.sock") {
		return nil
	}
	if len(names) == 0 {
		ids, err := runCmd(dbQueryTimeout, "docker", "ps", "-q", "--no-trunc")
		if names = strings.Fields(ids); err != nil || len(names) == 0 {
			return nil
		}
	}
	raw, err := runCmd(dbQueryTimeout, "docker", append([]string{"inspect", "--type", "container", "--"}, names...)...)
	var list []dockerInspect
	if err != nil || json.Unmarshal([]byte(raw), &list) != nil {
		return nil
	}
	return dockerDatabases(list)
}

// dockerDatabases recognises an engine by the version variable its official
// image sets, which images built on top of it (PostGIS, pgvector) inherit.
// shortcut: images that set none (Bitnami) are not found, add them when asked
func dockerDatabases(list []dockerInspect) []*dbEngine {
	var out []*dbEngine
	for _, c := range list {
		e := &dbEngine{DBEngine: shared.DBEngine{Container: strings.TrimPrefix(c.Name, "/"), Exposure: "none"}}
		e.ID = "docker-" + e.Container
		inner, data := "", ""
		for _, kv := range c.Config.Env {
			switch k, _, _ := strings.Cut(kv, "="); k {
			case "PG_MAJOR":
				e.Kind, e.Name, inner, data = shared.DBPostgres, "PostgreSQL", "5432/tcp", "/var/lib/postgresql"
			case "MARIADB_VERSION":
				e.Kind, e.Name, inner, data = shared.DBMySQL, "MariaDB", "3306/tcp", "/var/lib/mysql"
			case "MYSQL_VERSION":
				e.Kind, e.Name, inner, data = shared.DBMySQL, "MySQL", "3306/tcp", "/var/lib/mysql"
			}
		}
		if e.Kind == "" || !c.State.Running {
			continue
		}
		for _, b := range c.NetworkSettings.Ports[inner] {
			e.Port, _ = strconv.Atoi(b.HostPort)
			e.expose(b.HostIp)
		}
		e.DataMount = "/var/lib/docker"
		for _, mt := range c.Mounts {
			if strings.HasPrefix(mt.Destination, data) {
				e.DataMount, e.dataDir = mt.Source, mt.Source
			}
		}
		e.DataMount = mountOf(e.DataMount)
		out = append(out, e)
	}
	return out
}

// expose widens the exposure by one listening address.
func (e *dbEngine) expose(addr string) {
	rank := map[string]int{"": 0, "none": 0, "local": 1, "private": 2, "public": 3}
	level, where := "public", ""
	switch ip, err := netip.ParseAddr(strings.Trim(addr, "[]")); {
	case addr == "*" || addr == "":
	case err != nil:
		return
	case ip.IsLoopback():
		level, where = "local", "127.0.0.1"
	case ip.IsUnspecified():
	case ip.IsPrivate() || tailnet4.Contains(ip) || ip.IsLinkLocalUnicast():
		level, where = "private", ip.String()
	default:
		where = ip.String()
	}
	if rank[level] > rank[e.Exposure] {
		e.Exposure, e.Address = level, where
	}
}

func (m *dbManager) engine(id string) (*dbEngine, error) {
	var found []*dbEngine
	if name, docker := strings.CutPrefix(id, "docker-"); docker {
		found = dockerEngines(name)
	} else {
		found = systemEngines()
	}
	for _, e := range found {
		if e.ID == id {
			return e, nil
		}
	}
	return nil, &fsError{404, "this database server is not running"}
}

// ----------------------------------------------------------------- clients

// mysqlInContainer logs in with the root password the container was started
// with; it never leaves the container.
const mysqlInContainer = `f="${MARIADB_ROOT_PASSWORD_FILE:-$MYSQL_ROOT_PASSWORD_FILE}"
MYSQL_PWD="${MARIADB_ROOT_PASSWORD:-$MYSQL_ROOT_PASSWORD}"
if [ -n "$f" ]; then MYSQL_PWD="$(cat "$f")"; fi
export MYSQL_PWD
bin="$1"; shift
if [ "$bin" = client ]; then set -- "$(command -v mariadb || command -v mysql)" "$@"
else set -- "$(command -v mariadb-dump || command -v mysqldump)" "$@"; fi
exec "$@"`

// The same for the user a file is loaded as, whose password is in MYSQL_PWD.
const mysqlLoaderInContainer = `exec "$(command -v mariadb || command -v mysql)" "$@"`

// pgOwnNames makes Beacle's own queries, also after \connect, use only what
// comes with PostgreSQL. Otherwise the owner of a database could put a function
// of the same name in it and have the administrator run it.
const pgOwnNames = "PGOPTIONS=-c search_path=pg_catalog"

// cmd prepares psql/pg_dump or the MySQL client/dump: "query" for what Beacle
// asks itself, "client" for a file, or "dump".
func (e *dbEngine) cmd(ctx context.Context, tool string, args ...string) (*exec.Cmd, error) {
	pg, query := e.Kind == shared.DBPostgres, tool == "query"
	if query {
		tool = "client"
	}
	if pg {
		tool = map[string]string{"client": "psql", "dump": "pg_dump"}[tool]
	}
	if l := e.login; l != nil && pg {
		// Later options win over the ones for the administrator.
		extra := []string{"-U", l.user}
		if l.tcp {
			extra = append(extra, "-h", "127.0.0.1")
		}
		args = append(extra, args...)
	}
	if !pg && e.login != nil {
		return e.myLoaderCmd(ctx, args)
	}
	if e.Container != "" {
		argv := []string{"exec", "-i"}
		if pg && query {
			argv = append(argv, "-e", pgOwnNames)
		}
		if e.login != nil {
			// Not as root: psql also runs programs a file may name. The
			// password comes from the environment, not the command line.
			argv = append(argv, "-u", "65534:65534", "-e", "PGPASSWORD")
		}
		argv = append(argv, e.Container, "sh", "-c")
		if pg {
			argv = append(argv, `t="$1"; shift; exec "$t" -U "${POSTGRES_USER:-postgres}" "$@"`, "sh", tool)
		} else {
			argv = append(argv, mysqlInContainer, "sh", tool, "-uroot")
		}
		c := exec.CommandContext(ctx, "docker", append(argv, args...)...)
		if e.login != nil {
			c.Env = append(os.Environ(), "PGPASSWORD="+e.login.password)
		}
		return c, nil
	}
	if !pg {
		names := []string{"mariadb", "mysql"}
		if tool == "dump" {
			names = []string{"mariadb-dump", "mysqldump"}
		}
		for _, n := range names {
			if bin, err := exec.LookPath(n); err == nil {
				return exec.CommandContext(ctx, bin, append([]string{"--socket=" + e.socket, "-uroot"}, args...)...), nil
			}
		}
		return nil, fmt.Errorf("%s is not installed on this server", names[0])
	}
	bin, err := exec.LookPath(tool)
	if err != nil {
		return nil, fmt.Errorf("%s is not installed on this server", tool)
	}
	c := exec.CommandContext(ctx, bin, append([]string{"-h", e.socket, "-p", strconv.Itoa(e.Port)}, args...)...)
	c.Dir, c.Env = "/", os.Environ()
	if query {
		c.Env = append(c.Env, pgOwnNames)
	}
	if l := e.login; l != nil {
		c.Env = append(c.Env, "PGPASSWORD="+l.password, "PGUSER="+l.user, "HOME=/")
		if os.Geteuid() == 0 {
			// As nobody: psql also runs programs a file may name, and as the
			// database's account that would be the administrator again.
			c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
		}
		return c, nil
	}
	if os.Geteuid() == 0 {
		// Peer authentication wants the postgres account itself: whoever
		// owns the server's socket.
		st, err := os.Stat(filepath.Join(e.socket, ".s.PGSQL."+strconv.Itoa(e.Port)))
		if err != nil {
			return nil, err
		}
		sys := st.Sys().(*syscall.Stat_t)
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: sys.Uid, Gid: sys.Gid}}
		c.Env = append(c.Env, "HOME=/")
		if u, err := user.LookupId(strconv.Itoa(int(sys.Uid))); err == nil {
			c.Env = append(c.Env, "USER="+u.Username, "PGUSER="+u.Username)
		}
	}
	return c, nil
}

// myLoaderCmd is the MySQL client as the user a file is loaded with, and as
// nobody on the system, so neither side has an administrator's rights.
func (e *dbEngine) myLoaderCmd(ctx context.Context, args []string) (*exec.Cmd, error) {
	args = append([]string{"--user=" + e.login.user}, args...)
	env := append(os.Environ(), "MYSQL_PWD="+e.login.password, "HOME=/")
	if e.Container != "" {
		c := exec.CommandContext(ctx, "docker", append([]string{"exec", "-i", "-u", "65534:65534", "-e", "MYSQL_PWD",
			e.Container, "sh", "-c", mysqlLoaderInContainer, "sh"}, args...)...)
		c.Env = append(os.Environ(), "MYSQL_PWD="+e.login.password)
		return c, nil
	}
	for _, n := range []string{"mariadb", "mysql"} {
		if bin, err := exec.LookPath(n); err == nil {
			// An option file could name another user's password.
			c := exec.CommandContext(ctx, bin, append([]string{"--no-defaults", "--socket=" + e.socket}, args...)...)
			c.Dir, c.Env = "/", env
			if os.Geteuid() == 0 {
				c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
			}
			return c, nil
		}
	}
	return nil, errors.New("mariadb is not installed on this server")
}

func (e *dbEngine) clientArgs(db string) []string {
	if e.Kind == shared.DBPostgres {
		return []string{"-X", "-q", "-A", "-t", "-w", "-F", "\t", "-v", "ON_ERROR_STOP=1", "-d", pgConn(db)}
	}
	args := []string{"--batch", "--skip-column-names", "--default-character-set=utf8mb4"}
	if db != "" {
		args = append(args, "--database="+db)
	}
	return args
}

// pgConn keeps a database name from being read as a connection string.
func pgConn(db string) string {
	return "dbname='" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(db) + "'"
}

// pgConnect is psql's command to go on in another database. A bare name with
// "=" in it would be read as where to connect.
func pgConnect(db string) string {
	return "\\connect -reuse-previous=on '" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(pgConn(db)) + "'\n"
}

// tail keeps the end of a client's error output.
type tail struct{ b []byte }

func (t *tail) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > 2048 {
		t.b = t.b[len(t.b)-2048:]
	}
	return len(p), nil
}

var dbErrNoise = regexp.MustCompile(`(?m)^(psql:<stdin>:\d+: |mysqldump: |mariadb-dump: |pg_dump: |psql: |--------------)`)

func (t *tail) err(err error) error {
	if msg := strings.Join(strings.Fields(dbErrNoise.ReplaceAllString(string(t.b), "")), " "); msg != "" {
		return errors.New(msg)
	}
	return err
}

// sql runs statements and returns the rows. MySQL escapes tabs and newlines
// inside values itself. PostgreSQL does not, and anyone who may create a
// database could forge rows with a name, so there a row ends with a NUL, which
// no value can hold, and fields are split by a marker made up for the call.
func (e *dbEngine) sql(db, script string) ([][]string, error) {
	return e.sqlFor(dbQueryTimeout, db, script)
}

func (e *dbEngine) sqlFor(limit time.Duration, db, script string) ([][]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	if e.Kind == shared.DBPostgres && db == "" {
		db = "postgres"
	}
	args, field, row := e.clientArgs(db), "\t", "\n"
	if e.Kind == shared.DBPostgres {
		field, row = dbRandom(12), "\x00"
		args = append(args, "-F", field, "-0")
	}
	c, err := e.cmd(ctx, "query", args...)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	var stderr tail
	c.Stdin, c.Stdout, c.Stderr = strings.NewReader(script), &out, &stderr
	if err := c.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("the database did not answer in %.0f seconds", limit.Seconds())
		}
		return nil, stderr.err(err)
	}
	var rows [][]string
	for line := range strings.SplitSeq(out.String(), row) {
		if line != "" {
			rows = append(rows, strings.Split(line, field))
		}
	}
	return rows, nil
}

// ------------------------------------------------------------------- names

// Names Beacle creates are plain. Names that already exist only have to be
// safe to quote and to put in a file name's place.
var (
	dbNewName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,31}$`)
	dbOldName = regexp.MustCompile("^[^\\x00-\\x1f\\\\'\"`/]{1,64}$")
)

func checkNewName(what, s string) error {
	if !dbNewName.MatchString(s) {
		return fmt.Errorf("%s name: use up to 32 letters, digits, _ and -, starting with a letter", what)
	}
	return nil
}

func pgIdent(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }
func myIdent(s string) string { return "`" + strings.ReplaceAll(s, "`", "``") + "`" }
func sqlText(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func newDBPassword() string {
	const abc = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	b := make([]byte, 0, 28)
	one := make([]byte, 1)
	for len(b) < cap(b) {
		_, _ = rand.Read(one)
		if n := int(one[0]); n < 256/len(abc)*len(abc) {
			b = append(b, abc[n%len(abc)])
		}
	}
	return string(b)
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }
func atou(s string) uint64 {
	f, _ := strconv.ParseFloat(s, 64)
	return uint64(max(f, 0))
}

// ------------------------------------------------------------------- disks

func mountOf(p string) string {
	for st, err := os.Stat(p); ; p = filepath.Dir(p) {
		if p == "/" || p == "." {
			return "/"
		}
		up, upErr := os.Stat(filepath.Dir(p))
		if err == nil && upErr == nil && st.Sys().(*syscall.Stat_t).Dev != up.Sys().(*syscall.Stat_t).Dev {
			return p
		}
		st, err = up, upErr
	}
}

func diskFree(p string) (free, total uint64) {
	var st syscall.Statfs_t
	for syscall.Statfs(p, &st) != nil {
		if p == "/" || p == "." {
			return 0, 0
		}
		p = filepath.Dir(p)
	}
	return st.Bavail * uint64(st.Bsize), st.Blocks * uint64(st.Bsize)
}

// places lists mounted disks a backup could go to, the root first.
func places() []shared.DBPlace {
	b, _ := os.ReadFile("/proc/self/mounts")
	return placesFrom(string(b), func(p string) uint64 { f, _ := diskFree(p); return f })
}

func placesFrom(mounts string, free func(string) uint64) []shared.DBPlace {
	real := []string{"ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "nfs", "nfs4", "cifs", "overlay", "fuseblk", "vfat", "exfat", "bcachefs"}
	out := []shared.DBPlace{}
	seen := map[string]bool{}
	for line := range strings.Lines(mounts) {
		f := strings.Fields(line)
		if len(f) < 4 || !slices.Contains(real, f[2]) || seen[f[0]] || slices.Contains(strings.Split(f[3], ","), "ro") {
			continue
		}
		p := strings.ReplaceAll(f[1], `\040`, " ")
		if p != "/" && (f[2] == "overlay" || strings.HasPrefix(p, "/boot") || strings.HasPrefix(p, "/var/lib/docker") || strings.HasPrefix(p, "/snap")) {
			continue
		}
		seen[f[0]] = true
		out = append(out, shared.DBPlace{Path: p, FreeBytes: free(p)})
	}
	slices.SortFunc(out, func(a, b shared.DBPlace) int { return strings.Compare(a.Path, b.Path) })
	return out
}

// ---------------------------------------------------------------- overview

func (m *dbManager) overview() shared.DBOverview {
	found := append(systemEngines(), dockerEngines()...)
	out := shared.DBOverview{Engines: make([]shared.DBEngine, len(found)), Jobs: m.jobList(), Backups: m.backups(), Places: places()}
	if ip := tailscaleIPv4(); privateProbeIP(ip) {
		out.TailnetIP = ip
	}
	var wg sync.WaitGroup
	for i, e := range found {
		wg.Go(func() {
			if err := e.summary(); err != nil {
				e.Error = err.Error()
			}
			m.noteDataDir(e.dataDir)
			out.Engines[i] = e.DBEngine
		})
	}
	wg.Wait()
	return out
}

func (e *dbEngine) summary() error {
	q := pgSummary
	if e.Kind == shared.DBMySQL {
		q = mySummary
	}
	rows, err := e.sql("", q)
	if err != nil {
		return err
	}
	if len(rows) != 1 || len(rows[0]) != 5 {
		return errors.New("unexpected answer from the database")
	}
	r := rows[0]
	e.Version, e.Databases = r[0], atoi(r[1])
	if e.Kind == shared.DBMySQL && strings.Contains(r[0], "MariaDB") {
		e.Name = "MariaDB"
	}
	e.Version, _, _ = strings.Cut(e.Version, "-")
	e.Version, _, _ = strings.Cut(e.Version, " ")
	if e.Container == "" {
		e.DataMount, e.dataDir = mountOf(r[2]), r[2]
		e.Exposure = "none"
		if e.Kind == shared.DBMySQL {
			e.Port = atoi(r[3])
		}
		if r[4] != "" {
			for a := range strings.SplitSeq(r[4], ",") {
				if a = strings.TrimSpace(a); a == "localhost" {
					a = "127.0.0.1"
				}
				e.expose(a)
			}
		}
	}
	return nil
}

func (m *dbManager) detail(e *dbEngine) (shared.DBDetail, error) {
	d := shared.DBDetail{List: []shared.DBDatabase{}, Users: []shared.DBUser{}}
	if err := e.summary(); err != nil {
		return d, err
	}
	m.noteDataDir(e.dataDir)
	var err error
	if e.Kind == shared.DBPostgres {
		err = e.pgDetail(&d)
	} else {
		err = e.myDetail(&d)
	}
	d.DBEngine = e.DBEngine
	for _, db := range d.List {
		d.DataBytes += db.SizeBytes
	}
	free, total := diskFree(e.DataMount)
	d.DiskFree = free
	if total > 0 {
		d.DiskPercent = float64(total-free) * 100 / float64(total)
	}
	return d, err
}

// addGrants files (database, user, level) rows on both sides.
func addGrants(d *shared.DBDetail, rows []shared.DBGrant) {
	for _, g := range rows {
		if g.Level == shared.DBNone {
			continue
		}
		for i := range d.List {
			if d.List[i].Name == g.Database {
				d.List[i].Access = append(d.List[i].Access, shared.DBGrant{User: g.User, Level: g.Level})
			}
		}
		for i := range d.Users {
			if d.Users[i].Name == g.User {
				d.Users[i].Access = append(d.Users[i].Access, shared.DBGrant{Database: g.Database, Level: g.Level})
			}
		}
	}
}

// ----------------------------------------------------------------- changes

func (e *dbEngine) mustHave(d shared.DBDetail, db, usr string) error {
	if db != "" && (!dbOldName.MatchString(db) || !slices.ContainsFunc(d.List, func(x shared.DBDatabase) bool { return x.Name == db })) {
		return fmt.Errorf("there is no database %q", db)
	}
	if usr != "" {
		i := slices.IndexFunc(d.Users, func(x shared.DBUser) bool { return x.Name == usr })
		if i < 0 || !dbOldName.MatchString(usr) {
			return fmt.Errorf("there is no user %q", usr)
		}
		if d.Users[i].System {
			return fmt.Errorf("%s is a system account; Beacle does not change it", usr)
		}
	}
	return nil
}

func (m *dbManager) createDatabase(e *dbEngine, req shared.DBCreateRequest) (shared.DBCredentials, error) {
	m.ddl.Lock()
	defer m.ddl.Unlock()
	var cred shared.DBCredentials
	if err := checkNewName("database", req.Name); err != nil {
		return cred, err
	}
	d, err := m.detail(e)
	if err != nil {
		return cred, err
	}
	if e.mustHave(d, req.Name, "") == nil || req.Name == "mysql" || req.Name == "sys" {
		return cred, fmt.Errorf("%s already exists", req.Name)
	}
	switch {
	case req.NewUser:
		if cred, err = e.createUser(d, req.Owner); err != nil {
			return cred, err
		}
	case req.Owner != "":
		if err := e.mustHave(d, "", req.Owner); err != nil {
			return cred, err
		}
	}
	if e.Kind == shared.DBPostgres {
		q := "CREATE DATABASE " + pgIdent(req.Name)
		if req.Owner != "" {
			q += " OWNER " + pgIdent(req.Owner)
		}
		_, err = e.sql("", q+";")
	} else {
		q := "CREATE DATABASE " + myIdent(req.Name) + " CHARACTER SET utf8mb4;"
		if req.Owner != "" {
			q += myGrant(req.Name, req.Owner, shared.DBFull)
		}
		_, err = e.sql("", q)
	}
	if err != nil && req.NewUser {
		_ = e.dropUser(shared.DBDetail{}, req.Owner)
		cred = shared.DBCredentials{}
	}
	return cred, err
}

func (e *dbEngine) createUser(d shared.DBDetail, name string) (shared.DBCredentials, error) {
	c := shared.DBCredentials{User: name, Password: newDBPassword()}
	if err := checkNewName("user", name); err != nil {
		return shared.DBCredentials{}, err
	}
	if slices.ContainsFunc(d.Users, func(u shared.DBUser) bool { return u.Name == name }) {
		return shared.DBCredentials{}, fmt.Errorf("%s already exists", name)
	}
	q := pgNoLog + "CREATE ROLE " + pgIdent(name) + " LOGIN PASSWORD " + sqlText(c.Password) + ";"
	if e.Kind == shared.DBMySQL {
		q = "CREATE USER " + myUser(name) + " IDENTIFIED BY " + sqlText(c.Password) + ";"
	}
	if _, err := e.sql("", q); err != nil {
		return shared.DBCredentials{}, err
	}
	return c, nil
}

func (m *dbManager) saveUser(e *dbEngine, req shared.DBUserRequest, create bool) (shared.DBCredentials, error) {
	m.ddl.Lock()
	defer m.ddl.Unlock()
	var cred shared.DBCredentials
	d, err := m.detail(e)
	if err != nil {
		return cred, err
	}
	if !create {
		if err := e.mustHave(d, "", req.Name); err != nil {
			return cred, err
		}
	}
	for _, g := range req.Access {
		if err := e.mustHave(d, g.Database, ""); err != nil {
			return cred, err
		}
		if g.Level != shared.DBNone && g.Level != shared.DBRead && g.Level != shared.DBFull {
			return cred, errors.New("access must be none, read or full")
		}
		for _, db := range d.List {
			if db.Name == g.Database && e.Kind == shared.DBPostgres && db.Owner == req.Name {
				return cred, fmt.Errorf("%s owns %s; an owner always has full access", req.Name, db.Name)
			}
		}
	}
	if create {
		if cred, err = e.createUser(d, req.Name); err != nil {
			return cred, err
		}
	}
	for _, g := range req.Access {
		if e.Kind == shared.DBPostgres {
			_, err = e.sql(g.Database, pgGrant(g.Database, req.Name, g.Level))
		} else {
			_, err = e.sql("", myGrant(g.Database, req.Name, g.Level))
		}
		if err != nil {
			if create {
				_ = e.dropUser(d, req.Name)
			}
			return shared.DBCredentials{}, fmt.Errorf("%s: %w", g.Database, err)
		}
	}
	return cred, nil
}

func (m *dbManager) resetPassword(e *dbEngine, name string) (shared.DBCredentials, error) {
	m.ddl.Lock()
	defer m.ddl.Unlock()
	d, err := m.detail(e)
	if err == nil {
		err = e.mustHave(d, "", name)
	}
	if err != nil || name == "" {
		return shared.DBCredentials{}, errors.Join(err, errIf(name == "", "user is required"))
	}
	c := shared.DBCredentials{User: name, Password: newDBPassword()}
	q := pgNoLog + "ALTER ROLE " + pgIdent(name) + " PASSWORD " + sqlText(c.Password) + ";"
	if e.Kind == shared.DBMySQL {
		q = "ALTER USER " + myUser(name) + " IDENTIFIED BY " + sqlText(c.Password) + ";"
	}
	if _, err := e.sql("", q); err != nil {
		return shared.DBCredentials{}, err
	}
	return c, nil
}

func errIf(cond bool, msg string) error {
	if cond {
		return errors.New(msg)
	}
	return nil
}

func (m *dbManager) deleteUser(e *dbEngine, name string) error {
	m.ddl.Lock()
	defer m.ddl.Unlock()
	d, err := m.detail(e)
	if err != nil {
		return err
	}
	if name == "" {
		return errors.New("user is required")
	}
	if err := e.mustHave(d, "", name); err != nil {
		return err
	}
	for _, db := range d.List {
		if e.Kind == shared.DBPostgres && db.Owner == name {
			return fmt.Errorf("%s owns the database %s; delete the database first", name, db.Name)
		}
	}
	return e.dropUser(d, name)
}

func (e *dbEngine) dropUser(d shared.DBDetail, name string) error {
	if e.Kind == shared.DBMySQL {
		_, err := e.sql("", "DROP USER "+myUser(name)+";")
		return err
	}
	// What the user made goes to the owner of each database, so deleting a
	// user never deletes data.
	for _, db := range d.List {
		owner := db.Owner
		if _, err := e.sql(db.Name, "REASSIGN OWNED BY "+pgIdent(name)+" TO "+pgIdent(owner)+"; DROP OWNED BY "+pgIdent(name)+";"); err != nil {
			return fmt.Errorf("%s: %w", db.Name, err)
		}
	}
	_, err := e.sql("", "DROP ROLE "+pgIdent(name)+";")
	return err
}

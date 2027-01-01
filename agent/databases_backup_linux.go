//go:build linux

package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"beacle/shared"
)

// Backups are gzipped SQL files, 0600, each with a .json beside it that says
// what it is. A restore that replaces a database always leaves a copy of what
// it replaced.

type dbJob struct {
	shared.DBJob
	bytes  atomic.Int64
	cancel context.CancelFunc
	note   dbMark
}

const (
	dbIncomingDir = shared.DBBackupDir + "/incoming"
	// A backup must not be what fills the disk under a live database.
	dbKeepFree = 512 << 20
)

func dbRandom(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// -------------------------------------------------------------------- jobs

func (m *dbManager) jobList() []shared.DBJob {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []shared.DBJob{}
	for _, j := range m.jobs {
		c := j.DBJob
		c.Bytes = j.bytes.Load()
		out = append(out, c)
	}
	return out
}

// start runs work in the background, one job per engine at a time.
func (m *dbManager) start(engine, kind, database string, work func(ctx context.Context, j *dbJob) error) (shared.DBJob, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, j := range m.jobs {
		if j.Running && j.Engine == engine {
			return shared.DBJob{}, &fsError{409, "another backup or restore is still running on this database server"}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	j := &dbJob{cancel: cancel, DBJob: shared.DBJob{
		ID: dbRandom(8), Engine: engine, Kind: kind, Database: database, Running: true, Started: time.Now().UTC()}}
	m.jobs = append([]*dbJob{j}, m.jobs...)
	if len(m.jobs) > 20 {
		if i := slices.IndexFunc(m.jobs[10:], func(j *dbJob) bool { return !j.Running }); i >= 0 {
			m.jobs = slices.Delete(m.jobs, 10+i, 11+i)
		}
	}
	started := j.DBJob
	go func() {
		defer cancel()
		err := work(ctx, j)
		if ctx.Err() != nil && err != nil && !strings.Contains(err.Error(), "safety copy") && !strings.Contains(err.Error(), dbStillLocked) {
			err = errors.New("cancelled")
		}
		if err == nil || !strings.Contains(err.Error(), dbStillLocked) && !j.note.Failed {
			_ = os.Remove(m.markFile(j.ID))
		}
		m.update(j, func() {
			j.Running, j.Ended = false, time.Now().UTC()
			if err != nil {
				j.Error = err.Error()
			}
		})
	}()
	return started, nil
}

func (m *dbManager) update(j *dbJob, f func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f()
}

func (m *dbManager) phase(j *dbJob, p string) {
	j.bytes.Store(0)
	m.update(j, func() { j.Phase = p })
}

func (m *dbManager) cancelJob(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, j := range m.jobs {
		if j.ID == id && j.Running {
			if j.Phase == "drop" {
				return &fsError{409, "too late: the backup is made and the database is being deleted"}
			}
			j.cancel()
			return nil
		}
	}
	return &fsError{404, "this job is not running"}
}

// ----------------------------------------------------------------- dumping

type countWriter struct {
	w io.Writer
	n *atomic.Int64
}

func (c countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n.Add(int64(n))
	return n, err
}

// diskWriter stops before the disk is full.
type diskWriter struct {
	f     *os.File
	since int
}

func (d *diskWriter) Write(p []byte) (int, error) {
	if d.since += len(p); d.since > 16<<20 {
		d.since = 0
		if free, _ := diskFree(filepath.Dir(d.f.Name())); free < dbKeepFree {
			return 0, errors.New("stopped: less than 512 MB would be left on the disk")
		}
	}
	return d.f.Write(p)
}

// dump writes db as gzipped SQL and describes it. from is the name it has at
// the moment.
func (m *dbManager) dump(ctx context.Context, j *dbJob, e *dbEngine, db, from, reason string, w io.Writer) (*shared.DBBackup, error) {
	args := []string{"-w", "-d", pgConn(from)}
	if e.Kind == shared.DBMySQL {
		args = []string{"--single-transaction", "--quick", "--routines", "--events", "--hex-blob", "--default-character-set=utf8mb4"}
		if e.Name == "MySQL" {
			args = append(args, "--no-tablespaces", "--set-gtid-purged=OFF")
		}
		args = append(args, "--", from)
	}
	c, err := e.cmd(ctx, "dump", args...)
	if err != nil {
		return nil, err
	}
	made := time.Now().UTC()
	sum := sha256.New()
	var size, raw atomic.Int64
	gz := gzip.NewWriter(io.MultiWriter(countWriter{w, &size}, sum, countWriter{io.Discard, &j.bytes}))
	var stderr tail
	var writeErr error
	c.Stderr = &stderr
	out, err := c.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := c.Start(); err != nil {
		return nil, err
	}
	if _, writeErr = io.Copy(countWriter{gz, &raw}, out); writeErr != nil {
		_ = out.Close()
		_ = c.Process.Kill()
	}
	runErr := c.Wait()
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case writeErr != nil:
		return nil, writeErr
	case runErr != nil:
		return nil, stderr.err(runErr)
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return &shared.DBBackup{
		File:     dbFileSafe.ReplaceAllString(db, "_") + made.Format("_2006-01-02_150405.sql.gz"),
		Database: db, Kind: e.Kind, Version: e.Name + " " + e.Version, VPSID: m.cfg.VPSID, Engine: e.ID,
		Reason: reason, Size: size.Load(), RawSize: raw.Load(), SHA256: hex.EncodeToString(sum.Sum(nil)), Made: made,
	}, nil
}

var (
	dbFileSafe = regexp.MustCompile(`[^A-Za-z0-9_-]`)
	dbPartName = regexp.MustCompile(`^\.beacle-[0-9a-f]{16}\.part$`)
	dbFileName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,150}\.sql\.gz$`)
)

func dbBadDir(dir string) bool {
	// Agent and system locations too (audit F-08).
	return dir == "/" || slices.ContainsFunc([]string{"/proc", "/sys", "/dev", "/run", "/boot", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/opt/beacle-agent", "/var/lib/beacle",
		// A folder in here is a database to MySQL, or in the way of PostgreSQL.
		"/var/lib/mysql", "/var/lib/postgresql", "/var/lib/pgsql"}, func(bad string) bool {
		return dir == bad || strings.HasPrefix(dir, bad+"/")
	})
}

// badDir also knows the data folders of the servers found here, wherever their
// configuration puts them.
func (m *dbManager) badDir(dir string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return dbBadDir(dir) || slices.ContainsFunc(m.dataDirs, func(bad string) bool {
		return dir == bad || strings.HasPrefix(dir, bad+"/")
	})
}

func (m *dbManager) noteDataDir(dir string) {
	real, err := filepath.EvalSymlinks(dir)
	if err != nil || real == "/" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, d := range []string{filepath.Clean(dir), real} {
		if !slices.Contains(m.dataDirs, d) {
			m.dataDirs = append(m.dataDirs, d)
		}
	}
}

// backupDir checks and creates the directory a backup goes to.
func (m *dbManager) backupDir(dir string) (string, error) {
	if dir == "" {
		dir = shared.DBBackupDir
	}
	if !strings.HasPrefix(dir, "/") || strings.ContainsAny(dir, "\x00\n") {
		return "", errors.New("the folder has to be a full path, like /mnt/backups")
	}
	dir = filepath.Clean(dir)
	if m.cfg.DisableFiles && dir != shared.DBBackupDir && dir != dbIncomingDir {
		return "", errors.New("file access is disabled on this server; only " + shared.DBBackupDir + " can be used")
	}
	if dir == "/" {
		return "", errors.New("choose a folder, not the whole disk")
	}
	if m.badDir(dir) {
		return "", fmt.Errorf("%s is not a place for backups", dir)
	}
	// Resolve links in the part that already exists before anything is
	// created, so a link cannot send MkdirAll under a protected place (F-08).
	anc := dir
	for {
		if _, err := os.Lstat(anc); err == nil || anc == "/" {
			break
		}
		anc = filepath.Dir(anc)
	}
	realAnc, err := filepath.EvalSymlinks(anc)
	if err != nil {
		return "", err
	}
	if real := filepath.Join(realAnc, strings.TrimPrefix(dir, anc)); m.badDir(realAnc) || m.badDir(real) {
		return "", fmt.Errorf("%s is not a place for backups", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	// A link must not lead to one of those either.
	if real, err := filepath.EvalSymlinks(dir); err != nil || m.badDir(real) {
		return "", errors.Join(err, fmt.Errorf("%s is not a place for backups", dir))
	}
	if free, _ := diskFree(dir); free < dbKeepFree {
		return "", errors.New("less than 512 MB is free on that disk")
	}
	return dir, m.rememberDir(dir)
}

func (m *dbManager) dirsFile() string { return filepath.Join(m.cfg.StateDir(), "db-backup-dirs.json") }

func (m *dbManager) backupDirs() []string {
	dirs := []string{}
	b, _ := os.ReadFile(m.dirsFile())
	_ = json.Unmarshal(b, &dirs)
	if !slices.Contains(dirs, shared.DBBackupDir) {
		dirs = append([]string{shared.DBBackupDir}, dirs...)
	}
	return dirs
}

func (m *dbManager) rememberDir(dir string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	dirs := m.backupDirs()
	if dir == dbIncomingDir || slices.Contains(dirs, dir) {
		return nil
	}
	b, _ := json.Marshal(append(dirs, dir))
	return os.WriteFile(m.dirsFile(), b, 0o600)
}

// newPart opens the unfinished file a backup is written to.
func newPart(dir string) (*os.File, error) {
	return os.OpenFile(filepath.Join(dir, ".beacle-"+dbRandom(8)+".part"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
}

// finishPart gives a complete backup its name and description.
func finishPart(f *os.File, b *shared.DBBackup) error {
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return err
	}
	dir := filepath.Dir(f.Name())
	base := strings.TrimSuffix(b.File, ".sql.gz")
	for i := 2; ; i++ {
		// Link refuses an existing name, where a rename would replace it.
		err := os.Link(f.Name(), filepath.Join(dir, b.File))
		if errors.Is(err, os.ErrExist) && i < 100 {
			b.File = fmt.Sprintf("%s-%d.sql.gz", base, i)
			continue
		}
		if err != nil {
			// Disks without hard links (exFAT, some network shares).
			if _, statErr := os.Lstat(filepath.Join(dir, b.File)); statErr == nil {
				return err
			}
			if err := os.Rename(f.Name(), filepath.Join(dir, b.File)); err != nil {
				return err
			}
		}
		break
	}
	_ = os.Remove(f.Name())
	b.Path = filepath.Join(dir, b.File)
	meta, _ := json.MarshalIndent(b, "", "  ")
	// The folder can belong to another user, who could have put a link to a
	// system file under this name. O_EXCL does not follow it.
	_ = os.Remove(b.Path + ".json")
	mf, err := os.OpenFile(b.Path+".json", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = mf.Write(meta)
	return errors.Join(err, mf.Close())
}

func (m *dbManager) dumpToFile(ctx context.Context, j *dbJob, e *dbEngine, db, from, reason, dir string) (*shared.DBBackup, error) {
	dir, err := m.backupDir(dir)
	if err != nil {
		return nil, err
	}
	f, err := newPart(dir)
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	b, err := m.dump(ctx, j, e, db, from, reason, &diskWriter{f: f})
	if err != nil {
		return nil, err
	}
	if err := finishPart(f, b); err != nil {
		return nil, err
	}
	m.record(b.Path, b.SHA256)
	m.update(j, func() { j.Backup = b })
	return b, nil
}

func (m *dbManager) backup(e *dbEngine, req shared.DBBackupRequest) (shared.DBJob, error) {
	d, err := m.detail(e)
	if err != nil {
		return shared.DBJob{}, err
	}
	if req.Database == "" {
		return shared.DBJob{}, errors.New("database is required")
	}
	if err := e.mustHave(d, req.Database, ""); err != nil {
		return shared.DBJob{}, err
	}
	if req.Send == nil {
		if _, err := m.backupDir(req.Dir); err != nil {
			return shared.DBJob{}, err
		}
	}
	return m.start(e.ID, "backup", req.Database, func(ctx context.Context, j *dbJob) error {
		m.phase(j, "dump")
		if req.Send == nil {
			_, err := m.dumpToFile(ctx, j, e, req.Database, req.Database, shared.DBBackupManual, req.Dir)
			return err
		}
		b, err := sendBackup(ctx, *req.Send, func(w io.Writer) (*shared.DBBackup, error) {
			return m.dump(ctx, j, e, req.Database, req.Database, shared.DBBackupManual, w)
		})
		m.update(j, func() { j.Backup = b })
		return err
	})
}

// ----------------------------------------------------------- stored backups

func readMeta(p string) (*shared.DBBackup, bool) {
	st, err := os.Lstat(p)
	file, metaErr := os.Lstat(p + ".json")
	if err != nil || metaErr != nil || !st.Mode().IsRegular() || !file.Mode().IsRegular() || file.Size() > 64<<10 {
		return nil, false
	}
	raw, err := os.ReadFile(p + ".json")
	var b shared.DBBackup
	if err != nil || json.Unmarshal(raw, &b) != nil || b.Database == "" {
		return nil, false
	}
	b.Path, b.File, b.Size = p, filepath.Base(p), st.Size()
	return &b, true
}

func (m *dbManager) backups() []shared.DBBackup {
	out := []shared.DBBackup{}
	for _, dir := range m.backupDirs() {
		found, _ := filepath.Glob(strings.NewReplacer(`\`, `\\`, "*", `\*`, "?", `\?`, "[", `\[`).Replace(dir) + "/*.sql.gz")
		for _, p := range found {
			if b, ok := readMeta(p); ok {
				out = append(out, *b)
			}
		}
	}
	slices.SortFunc(out, func(a, b shared.DBBackup) int { return b.Made.Compare(a.Made) })
	return out
}

func (m *dbManager) stored(p string) (*shared.DBBackup, error) {
	for _, b := range m.backups() {
		if b.Path == p {
			return &b, nil
		}
	}
	return nil, &fsError{404, "this backup is no longer there"}
}

func (m *dbManager) deleteBackup(p string) error {
	b, err := m.stored(p)
	if err != nil {
		return err
	}
	m.record(b.Path, "")
	return errors.Join(os.Remove(b.Path), os.Remove(b.Path+".json"))
}

// The agent keeps its own note of what each backup held. The folder may be
// writable by others, who could swap a file together with its description.
func (m *dbManager) recordsFile() string { return filepath.Join(m.cfg.StateDir(), "db-backups.json") }

func (m *dbManager) records() map[string]string {
	out := map[string]string{}
	b, _ := os.ReadFile(m.recordsFile())
	_ = json.Unmarshal(b, &out)
	if out == nil { // the file says "null"
		out = map[string]string{}
	}
	return out
}

// own says this server made the backup. Early builds of 2.3.6 noted one that
// came from another server too, and its description still names that server.
func (m *dbManager) own(path string, meta *shared.DBBackup) bool {
	return meta != nil && meta.SHA256 != "" && m.records()[path] == meta.SHA256 && meta.VPSID == m.cfg.VPSID
}

// record notes a backup's checksum, or forgets it when sum is empty. A note
// that cannot be written only means AI agents may not restore that backup.
func (m *dbManager) record(path, sum string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	all := m.records()
	if all[path] = sum; sum == "" {
		delete(all, path)
	}
	b, _ := json.Marshal(all)
	err := os.WriteFile(m.recordsFile()+".new", b, 0o600)
	if err == nil {
		err = os.Rename(m.recordsFile()+".new", m.recordsFile())
	}
	if err != nil {
		log.Printf("databases: note of backup %s: %v", path, err)
	}
}

// --------------------------------------------------------- server to server

type dbIncoming struct {
	from, dir string
	f         *os.File
	sum       string
	busy      bool
	timer     *time.Timer
}

const dbReceiveIdle = 2 * time.Minute

func (m *dbManager) expect(req shared.DBReceive) (shared.DBSend, error) {
	ip := tailscaleIPv4()
	if !privateProbeIP(ip) || !privateProbeIP(req.From) {
		return shared.DBSend{}, errors.New("backups go straight from server to server over Tailscale, and one of these servers is not on it")
	}
	dir, err := req.Dir, error(nil)
	if dir == "" {
		dir, err = m.staging()
	} else {
		dir, err = m.backupDir(dir)
	}
	if err != nil {
		return shared.DBSend{}, err
	}
	port := m.cfg.ListenPort
	if port == 0 {
		port = shared.DefaultAgentPort
	}
	token := dbRandom(32)
	in := &dbIncoming{from: req.From, dir: dir}
	in.timer = time.AfterFunc(dbReceiveIdle, func() { m.forget(token) })
	m.mu.Lock()
	m.recv[token] = in
	m.mu.Unlock()
	return shared.DBSend{Addr: net.JoinHostPort(ip, fmt.Sprint(port)), Token: token}, nil
}

func (m *dbManager) forget(token string) {
	m.mu.Lock()
	in := m.recv[token]
	delete(m.recv, token)
	m.mu.Unlock()
	if in != nil && in.f != nil {
		_ = in.f.Close()
		_ = os.Remove(in.f.Name())
	}
}

// receive takes one announced backup: the file with PUT, then its
// description with POST. Anything not announced is a 404.
func (m *dbManager) receive(w http.ResponseWriter, r *http.Request) {
	given := strings.TrimPrefix(r.URL.Path, shared.DBReceivePath)
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	m.mu.Lock()
	var in *dbIncoming
	token := ""
	for t, x := range m.recv {
		if subtle.ConstantTimeCompare([]byte(t), []byte(given)) == 1 && x.from == host && !x.busy {
			in, token = x, t
			in.busy = true
		}
	}
	m.mu.Unlock()
	if in == nil {
		http.NotFound(w, r)
		return
	}
	fail := func(err error) {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(time.Minute))
		m.forget(token)
		jsonErr(w, 400, err.Error())
	}
	switch {
	case r.Method == http.MethodPut && in.f == nil:
		f, err := newPart(in.dir)
		if err != nil {
			fail(err)
			return
		}
		// The timer may have dropped this announcement while the file was
		// being made. Keep the file only if it is still announced (F-10).
		m.mu.Lock()
		if m.recv[token] != in {
			m.mu.Unlock()
			_ = f.Close()
			_ = os.Remove(f.Name())
			fail(errors.New("the announcement has expired"))
			return
		}
		in.f = f
		m.mu.Unlock()
		sum := sha256.New()
		out := io.MultiWriter(&diskWriter{f: f}, sum)
		ctl := http.NewResponseController(w)
		buf := make([]byte, 256<<10)
		for {
			in.timer.Reset(dbReceiveIdle)
			_ = ctl.SetReadDeadline(time.Now().Add(dbReceiveIdle))
			n, readErr := r.Body.Read(buf)
			if _, err := out.Write(buf[:n]); err != nil {
				fail(err)
				return
			}
			if readErr == io.EOF {
				break
			}
			if readErr != nil {
				fail(readErr)
				return
			}
		}
		_ = ctl.SetWriteDeadline(time.Now().Add(time.Minute))
		in.sum = hex.EncodeToString(sum.Sum(nil))
		in.timer.Reset(dbReceiveIdle)
		m.mu.Lock()
		in.busy = false
		m.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && in.f != nil:
		// The description is small; a slow sender must not hold the handler (F-10).
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(dbReceiveIdle))
		var b shared.DBBackup
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&b); err != nil {
			fail(err)
			return
		}
		if b.SHA256 != in.sum || !dbFileName.MatchString(b.File) || b.Database == "" {
			fail(errors.New("the file did not arrive intact"))
			return
		}
		if err := finishPart(in.f, &b); err != nil {
			fail(err)
			return
		}
		// It gets no record: another server's word is not enough to load a file
		// with administrator rights here.
		m.record(b.Path, "")
		in.timer.Stop()
		in.f = nil
		m.forget(token)
		jsonOut(w, 200, b)
	default:
		fail(errors.New("unexpected request"))
	}
}

// sendBackup streams what produce writes to the agent that announced to.
func sendBackup(ctx context.Context, to shared.DBSend, produce func(io.Writer) (*shared.DBBackup, error)) (*shared.DBBackup, error) {
	host, _, err := net.SplitHostPort(to.Addr)
	if err != nil || !privateProbeIP(host) || to.Token == "" {
		return nil, errors.New("bad destination address")
	}
	url := "http://" + to.Addr + shared.DBReceivePath + to.Token
	client := &http.Client{Transport: &http.Transport{
		// The other agent takes the file from this address only.
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(tailscaleIPv4())}}).DialContext,
		ResponseHeaderTimeout: time.Minute,
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	do := func(method string, body io.Reader) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, method, url, body)
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("the other server did not take the backup: %w", errors.Unwrap(err))
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		if resp.StatusCode >= 300 {
			var e shared.APIError
			_ = json.Unmarshal(b, &e)
			return nil, fmt.Errorf("the other server refused the backup: %s", cmpOr(e.Error, resp.Status))
		}
		return b, nil
	}
	pr, pw := io.Pipe()
	var b *shared.DBBackup
	var madeErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		b, madeErr = produce(pw)
		// An error here breaks the upload, so a half-made file is never
		// mistaken for a whole one.
		_ = pw.CloseWithError(madeErr)
	}()
	_, err = do(http.MethodPut, pr)
	_ = pr.CloseWithError(io.ErrClosedPipe)
	<-done
	if err != nil && (madeErr == nil || errors.Is(madeErr, io.ErrClosedPipe)) {
		return nil, err
	}
	if madeErr != nil {
		return nil, madeErr
	}
	meta, _ := json.Marshal(b)
	answer, err := do(http.MethodPost, bytes.NewReader(meta))
	if err != nil {
		return nil, err
	}
	var stored shared.DBBackup
	return &stored, json.Unmarshal(answer, &stored)
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// staging is the private directory for files uploaded or sent for a restore.
func (m *dbManager) staging() (string, error) {
	dir, err := m.backupDir(dbIncomingDir)
	if err != nil {
		return "", err
	}
	// Leftovers of restores that never started.
	old, _ := os.ReadDir(dir)
	for _, f := range old {
		if info, err := f.Info(); err == nil && info.Mode().IsRegular() && time.Since(info.ModTime()) > 48*time.Hour {
			_ = os.Remove(filepath.Join(dir, f.Name()))
		}
	}
	return dir, nil
}

// sendFile sends an SQL file Beacle did not make, once it checks out as one.
func (m *dbManager) sendFile(to shared.DBSend) (shared.DBJob, error) {
	p := filepath.Clean(to.Path)
	if m.cfg.DisableFiles || !strings.HasPrefix(p, "/") {
		return shared.DBJob{}, &fsError{404, "this backup is no longer there"}
	}
	name := dbFileSafe.ReplaceAllString(strings.TrimSuffix(strings.TrimSuffix(filepath.Base(p), ".gz"), ".sql"), "_")
	return m.start("send-"+p, "send", name, func(ctx context.Context, j *dbJob) error {
		m.phase(j, "check")
		f, err := checkDBFile(ctx, p, "", &j.bytes)
		if err != nil {
			return err
		}
		defer f.close()
		m.phase(j, "send")
		got, err := sendBackup(ctx, to, func(w io.Writer) (*shared.DBBackup, error) {
			r, h, err := f.open()
			if err != nil {
				return nil, err
			}
			defer h.Close()
			sum := sha256.New()
			gz := gzip.NewWriter(io.MultiWriter(countWriter{w, &j.bytes}, sum))
			if _, err := io.Copy(gz, r); err != nil {
				return nil, err
			}
			if err := gz.Close(); err != nil {
				return nil, err
			}
			return &shared.DBBackup{File: "file_" + name + ".sql.gz", Database: name, Kind: f.kind, Reason: shared.DBBackupManual,
				RawSize: f.raw, SHA256: hex.EncodeToString(sum.Sum(nil)), Made: time.Now().UTC()}, nil
		})
		m.update(j, func() { j.Backup = got })
		return err
	})
}

func (m *dbManager) sendStored(to shared.DBSend) (shared.DBJob, error) {
	b, err := m.stored(to.Path)
	// Only a backup this agent recorded as its own goes out under its own
	// description. Anything else, such as a file placed by hand with a .json
	// next to it, is sent as a plain file, which the receiver keeps as foreign
	// (audit F-04).
	if err != nil || !m.own(b.Path, b) {
		return m.sendFile(to)
	}
	return m.start("send-"+b.File, "send", b.Database, func(ctx context.Context, j *dbJob) error {
		m.phase(j, "send")
		got, err := sendBackup(ctx, to, func(w io.Writer) (*shared.DBBackup, error) {
			f, err := os.Open(b.Path)
			if err != nil {
				return nil, err
			}
			defer f.Close()
			_, err = io.Copy(countWriter{w, &j.bytes}, f)
			return b, err
		})
		m.update(j, func() { j.Backup = got })
		return err
	})
}

// --------------------------------------------------------------- restoring

type dbFile struct {
	path string
	kind string // "" when the file does not say
	raw  int64
	// roles the file hands things to (PostgreSQL)
	roles []string
	// databases it writes to by name (MySQL)
	dbs  []string
	meta *shared.DBBackup
	// trialOf is the MySQL database this is for, when it is loaded into another.
	trialOf string
	// for a load without administrator rights
	aside      []sqlAside
	extensions []sqlExtension
	// The checked file stays open, so what is loaded is what was checked even
	// if another one takes its name meanwhile.
	held *os.File
}

func (f *dbFile) close() {
	if f.held != nil {
		_ = f.held.Close()
	}
}

func (f *dbFile) open() (io.Reader, io.Closer, error) {
	var h *os.File
	var done io.Closer = io.NopCloser(nil)
	var err error
	if f.held != nil {
		h = f.held
		_, err = h.Seek(0, io.SeekStart)
	} else if h, err = os.Open(f.path); err == nil {
		done = h
	}
	if err != nil {
		return nil, nil, err
	}
	br := bufio.NewReaderSize(h, 256<<10)
	if magic, _ := br.Peek(2); len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			_ = done.Close()
			return nil, nil, err
		}
		return gz, done, nil
	}
	return br, done, nil
}

// discardCtx reads r to the end, stopping as soon as ctx is done (audit F-09:
// io.Copy here ignored a cancelled job until the whole file was read).
func discardCtx(ctx context.Context, r io.Reader) error {
	buf := make([]byte, 256<<10)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		_, err := r.Read(buf)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// check reads the whole file before anything is touched: that it unpacks, is
// complete and holds one database, not commands that would switch to another
// one halfway. kind is what it is read as when it does not say itself.
func checkDBFile(ctx context.Context, p, kind string, count *atomic.Int64) (_ *dbFile, err error) {
	// Without O_NONBLOCK a pipe under this name would hang the open.
	held, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = held.Close()
		}
	}()
	f := &dbFile{path: p, held: held}
	st, err := held.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() == 0 {
		return nil, errors.New("this is not a backup file")
	}
	if meta, ok := readMeta(p); ok {
		f.meta = meta
		sum := sha256.New()
		if _, err = io.Copy(sum, held); err != nil {
			return nil, err
		}
		if hex.EncodeToString(sum.Sum(nil)) != meta.SHA256 {
			return nil, errors.New("this backup has changed since it was made, so it is damaged")
		}
	}
	r, h, err := f.open()
	if err != nil {
		return nil, fmt.Errorf("the file cannot be unpacked: %w", err)
	}
	defer h.Close()
	var raw atomic.Int64
	scan := newSQLScan(io.TeeReader(r, io.MultiWriter(countWriter{io.Discard, &raw}, countWriter{io.Discard, count})), kind)
	head, _ := scan.br.Peek(16 << 10)
	switch {
	case bytes.HasPrefix(head, []byte("PGDMP")):
		return nil, errors.New("this is a pg_dump custom-format file; make a plain SQL one (pg_dump without -Fc)")
	case bytes.Contains(head, []byte("PostgreSQL database cluster dump")):
		return nil, errors.New("this file holds a whole PostgreSQL server (pg_dumpall), not one database")
	case bytes.Contains(head, []byte("PostgreSQL database dump")):
		f.kind = shared.DBPostgres
	case bytes.Contains(head, []byte("MySQL dump")), bytes.Contains(head, []byte("MariaDB dump")), bytes.Contains(head, []byte("phpMyAdmin SQL Dump")):
		f.kind = shared.DBMySQL
	case bytes.IndexByte(head, 0) >= 0:
		return nil, errors.New("this is not an SQL file")
	}
	own := bytes.Contains(head, []byte("-- MySQL dump")) || bytes.Contains(head, []byte("-- MariaDB dump")) || f.kind == shared.DBPostgres
	if f.kind != "" {
		kind, scan.my = f.kind, f.kind == shared.DBMySQL
	}
	if kind == "" {
		// Only on its way to another server, which checks it as what it is for.
		err = discardCtx(ctx, scan.br)
	} else {
		err = scan.run(ctx)
	}
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case errors.Is(err, gzip.ErrChecksum), errors.Is(err, io.ErrUnexpectedEOF):
		return nil, fmt.Errorf("the file is damaged: %w", err)
	case err != nil:
		return nil, err
	case own && !scan.complete:
		return nil, errors.New("the file is cut off: its end is missing")
	}
	f.raw = raw.Load()
	f.roles = sortedNames(scan.roles, "PUBLIC", "CURRENT_USER", "SESSION_USER")
	f.dbs = sortedNames(scan.dbs)
	f.aside, f.extensions = scan.aside, scan.extensions
	return f, nil
}

func (e *dbEngine) load(ctx context.Context, j *dbJob, f *dbFile, db string) error {
	r, h, err := f.open()
	if err != nil {
		return err
	}
	defer h.Close()
	aside := f.aside
	if e.login == nil {
		aside = slices.DeleteFunc(slices.Clone(aside), func(a sqlAside) bool { return !a.command })
	}
	r = &blankReader{r: r, aside: aside}
	if e.Kind == shared.DBPostgres && e.pgRestricts(db) {
		// From here on psql runs no command of its own, whatever the check of the
		// file missed. Only this key, which the file cannot know, would end that.
		r = io.MultiReader(strings.NewReader("\\restrict "+dbRandom(16)+"\n"), r)
	}
	args := e.clientArgs(db)
	if e.Kind == shared.DBMySQL {
		// Without these the client itself runs "system …" lines and reads local
		// files, as root.
		args = append(args, "--binary-mode", "--local-infile=0")
	}
	if f.trialOf != "" {
		args = append(args, "--force") // renamedErrors decides what counts
	}
	c, err := e.cmd(ctx, "client", args...)
	if err != nil {
		return err
	}
	var stderr tail
	c.Stdin, c.Stderr = io.TeeReader(r, countWriter{io.Discard, &j.bytes}), &stderr
	named := renamedErrors{of: "'" + f.trialOf + ".", trial: "'" + db + "."}
	if f.trialOf != "" {
		c.Stderr = io.MultiWriter(&stderr, &named)
	}
	err = c.Run()
	if ctx.Err() != nil && err != nil {
		return ctx.Err()
	}
	if named.bad != "" {
		return errors.New(named.bad)
	}
	// Only the client's own "there were errors" may be about those views, not a
	// file that broke off or a client that was killed.
	var exit *exec.ExitError
	if named.seen && errors.As(err, &exit) && exit.ExitCode() == 1 {
		return nil
	}
	if err != nil {
		return stderr.err(err)
	}
	return nil
}

// renamedErrors reads what the MySQL client says during a trial load. MariaDB
// writes some views with the name of their own database in front of the columns,
// and those cannot be made in the trial database, only in the real one. bad is
// the first error that is about anything else.
type renamedErrors struct {
	of, trial string
	line      []byte
	seen      bool
	bad       string
}

func (r *renamedErrors) Write(p []byte) (int, error) {
	for _, c := range p {
		if c != '\n' {
			if len(r.line) < 1024 {
				r.line = append(r.line, c)
			}
			continue
		}
		l := string(r.line)
		r.line = r.line[:0]
		switch {
		case !strings.HasPrefix(l, "ERROR ") || r.bad != "":
		case strings.HasPrefix(l, "ERROR 1054 ") && strings.Contains(l, r.of):
			r.seen = true
		case r.seen && (strings.HasPrefix(l, "ERROR 1146 ") || strings.HasPrefix(l, "ERROR 1356 ")) && strings.Contains(l, r.trial):
			// Another view that uses one of those.
		default:
			r.bad = l
		}
	}
	return len(p), nil
}

func (m *dbManager) restore(e *dbEngine, req shared.DBRestoreRequest) (shared.DBJob, error) {
	none := shared.DBJob{}
	p := filepath.Clean(req.Path)
	if !strings.HasPrefix(p, "/") {
		return none, errors.New("the path to the file has to be a full path")
	}
	if m.cfg.DisableFiles {
		// Check where the file really is, not the link name (audit F-12).
		real, err := filepath.EvalSymlinks(p)
		if err != nil || (filepath.Dir(real) != shared.DBBackupDir && filepath.Dir(real) != dbIncomingDir) {
			return none, errors.New("file access is disabled on this server")
		}
		p = real
	}
	if _, err := os.Stat(p); err != nil {
		return none, err
	}
	if req.OwnOnly {
		if b, err := m.stored(p); err != nil || !m.own(p, b) {
			return none, errors.New("AI agents restore only backups Beacle made on this server; restore this file in the app")
		}
	}
	d, err := m.detail(e)
	if err != nil {
		return none, err
	}
	if req.Database == "" {
		return none, errors.New("database is required")
	}
	exists := e.mustHave(d, req.Database, "")
	if req.Replace && exists != nil {
		return none, exists
	}
	if !req.Replace {
		if err := checkNewName("database", req.Database); err != nil {
			return none, err
		}
		if exists == nil {
			return none, fmt.Errorf("%s already exists", req.Database)
		}
	}
	return m.start(e.ID, "restore", req.Database, func(ctx context.Context, j *dbJob) error {
		if req.Staged && filepath.Dir(p) == dbIncomingDir {
			defer func() { _, _ = os.Remove(p), os.Remove(p+".json") }()
		}
		m.phase(j, "check")
		f, err := checkDBFile(ctx, p, e.Kind, &j.bytes)
		if err != nil {
			return err
		}
		defer f.close()
		if was := m.records()[p]; was != "" && (f.meta == nil || f.meta.SHA256 != was) {
			return errors.New("this backup is not the file Beacle saved under this name: someone changed it")
		}
		if f.kind != "" && f.kind != e.Kind {
			return fmt.Errorf("this file is from another kind of database, not from %s", e.Name)
		}
		for _, db := range f.dbs {
			if db != req.Database {
				return fmt.Errorf("this file writes to a database it names itself, %s, not to the one chosen here", db)
			}
		}
		if free, _ := diskFree(e.DataMount); free < uint64(f.raw)*3/2+dbKeepFree {
			return fmt.Errorf("not enough free disk space: the unpacked file has %d MB", f.raw>>20)
		}
		if e.Kind == shared.DBPostgres {
			return m.pgRestore(ctx, j, e, f, d, req)
		}
		return m.myRestore(ctx, j, e, f, req)
	})
}

// ------------------------------------------------------ PostgreSQL restore

const pgTerminate = "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND datname = "

func (e *dbEngine) pgDrop(db string) error {
	_, err := e.sqlFor(dbDropTimeout, "", pgTerminate+sqlText(db)+";\nDROP DATABASE IF EXISTS "+pgIdent(db)+";")
	return err
}

// pgCreateLike makes an empty database with the encoding, locale and owner of
// like, when that exists here.
func (e *dbEngine) pgCreateLike(db, like string) error {
	rows, err := e.sql("", `SELECT pg_get_userbyid(d.datdba), pg_encoding_to_char(d.encoding), d.datcollate, d.datctype,
 coalesce(to_jsonb(d)->>'datlocprovider', 'c'), coalesce(to_jsonb(d)->>'datlocale', to_jsonb(d)->>'daticulocale', '')
 FROM pg_database d WHERE d.datname = `+sqlText(like)+";")
	if err != nil {
		return err
	}
	q := "CREATE DATABASE " + pgIdent(db) + " TEMPLATE template0"
	if len(rows) == 1 && len(rows[0]) == 6 {
		r := rows[0]
		q += " OWNER " + pgIdent(r[0]) + " ENCODING " + sqlText(r[1]) + " LC_COLLATE " + sqlText(r[2]) + " LC_CTYPE " + sqlText(r[3])
		switch r[4] {
		case "i":
			q += " LOCALE_PROVIDER icu ICU_LOCALE " + sqlText(r[5])
		case "b":
			q += " LOCALE_PROVIDER builtin BUILTIN_LOCALE " + sqlText(r[5])
		}
	}
	_, err = e.sql("", q+";")
	return err
}

// pgAddRoles creates the roles a file needs and this server lacks, without
// login: a backup from another server then keeps its owners and rights.
func (e *dbEngine) pgAddRoles(roles []string) ([]string, error) {
	rows, err := e.sql("", "SELECT quote_ident(rolname) FROM pg_roles;")
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for _, r := range rows {
		have[r[0]] = true
	}
	var added []string
	for _, r := range roles {
		if have[r] || strings.HasPrefix(r, "pg_") {
			continue
		}
		// r is an identifier as pg_dump wrote it, already quoted if needed.
		if _, err := e.sql("", "CREATE ROLE "+r+" NOLOGIN;"); err != nil {
			return added, err
		}
		added = append(added, strings.Trim(r, `"`))
	}
	return added, nil
}

func (m *dbManager) pgRestore(ctx context.Context, j *dbJob, e *dbEngine, f *dbFile, d shared.DBDetail, req shared.DBRestoreRequest) (err error) {
	like := req.Database
	if !req.Replace && f.meta != nil && f.meta.VPSID == m.cfg.VPSID && f.meta.Engine == e.ID {
		like = f.meta.Database
	}
	target := req.Database
	if req.Replace {
		target = "beacle_restore_" + dbRandom(4)
	}
	added, err := e.pgAddRoles(f.roles)
	m.update(j, func() { j.NewRoles = added })
	in := false
	defer func() {
		if in {
			return
		}
		// Nothing was restored, so nothing needs them.
		for _, r := range added {
			_, _ = e.sql("", "DROP ROLE "+pgIdent(strings.ReplaceAll(r, `""`, `"`))+";")
		}
		m.update(j, func() { j.NewRoles = nil })
	}()
	if err != nil {
		return err
	}
	// The data goes into a new database first. Until the swap at the end
	// nothing has happened to the one being replaced.
	m.phase(j, "load")
	if req.Replace {
		if err := m.mark(j, func(k *dbMark) { k.Trial = target }); err != nil {
			return err
		}
	}
	if err := e.pgCreateLike(target, like); err != nil {
		return err
	}
	own, loader := m.own(f.path, f.meta), dbLoaderPrefix+dbRandom(4)
	if err = m.mark(j, func(k *dbMark) { k.Loader = loader }); err == nil {
		// Runs after the database is dropped, if it comes to that.
		defer func() { _ = e.pgDropLoader(loader) }()
		err = e.loadRestricted(ctx, j, f, target, loader, own)
		// shortcut: where the server takes no password from a new user (the
		// RHEL default), an own backup still loads as the administrator. The
		// owner's decision against audit F-05: without it no restore works there.
		if own && errors.Is(err, errNoLogin) {
			err = e.load(ctx, j, f, target)
		}
	}
	if err != nil {
		return errors.Join(err, e.pgDrop(target))
	}
	if _, err := e.sql(target, "ANALYZE;"); err != nil {
		// Only statistics; the server gathers them by itself later.
		_ = err
	}
	if !req.Replace {
		in = true
		return nil
	}
	m.phase(j, "copy")
	aside, thaw, err := m.pgFreeze(j, e, req.Database)
	if err != nil {
		return errors.Join(fmt.Errorf("nothing was replaced: %w", err), e.pgDrop(target))
	}
	defer func() { err = errors.Join(err, thaw()) }()
	if _, err := m.dumpToFile(ctx, j, e, req.Database, aside, shared.DBBackupBeforeRestore, ""); err != nil {
		return errors.Join(fmt.Errorf("could not save the current state first, so nothing was replaced: %w", err), e.pgDrop(target))
	}
	m.phase(j, "swap")
	if err := e.pgSwap(req.Database, aside, target); err != nil {
		return errors.Join(fmt.Errorf("nothing was replaced: %w", err), e.pgDrop(target))
	}
	in = true
	if err := e.pgDrop(aside); err != nil {
		return fmt.Errorf("the backup is restored, but the old data is still there as %s: %w", aside, err)
	}
	return nil
}

// pgFreeze takes a database away from apps, so the safety copy holds everything
// they saved: it gets another name until the returned func gives the old one
// back. A connection limit would not do, superusers ignore it, and in Docker
// the app usually is one. An empty database that takes no connections holds
// the old name, or an app could create a new one under it.
func (m *dbManager) pgFreeze(j *dbJob, e *dbEngine, db string) (string, func() error, error) {
	rows, err := e.sql("", "SELECT datallowconn FROM pg_database WHERE datname = "+sqlText(db)+";")
	if err != nil || len(rows) != 1 || rows[0][0] != "t" {
		return "", nil, errors.Join(err, errIf(err == nil, "the database is gone or takes no connections"))
	}
	aside := "beacle_old_" + dbRandom(4)
	if err := m.mark(j, func(k *dbMark) { k.Aside = aside }); err != nil {
		return "", nil, err
	}
	thaw := m.thaw("the database "+db+" is "+dbStillLocked+", under the name "+aside, func() error { return e.pgBack(db, aside) })
	hold := pgHold(aside)
	_, err = e.sql("", "CREATE DATABASE "+pgIdent(hold)+" TEMPLATE template0 ALLOW_CONNECTIONS false;\n"+
		"COMMENT ON DATABASE "+pgIdent(hold)+" IS "+sqlText(hold)+";\nALTER DATABASE "+pgIdent(db)+" ALLOW_CONNECTIONS false;")
	for try := 0; err == nil; try++ {
		_, err = e.sql("", pgTerminate+sqlText(db)+";\nBEGIN;\nALTER DATABASE "+pgIdent(db)+" RENAME TO "+pgIdent(aside)+";\n"+
			"ALTER DATABASE "+pgIdent(hold)+" RENAME TO "+pgIdent(db)+";\nCOMMIT;\nALTER DATABASE "+pgIdent(aside)+" ALLOW_CONNECTIONS true;")
		if err == nil {
			return aside, thaw, nil
		}
		if try < 2 && strings.Contains(err.Error(), "being accessed") {
			err = nil
		}
	}
	return "", nil, errors.Join(err, thaw())
}

// pgHold names the placeholder. The same text is its comment, which tells it
// from a real database once it is renamed.
func pgHold(aside string) string { return strings.Replace(aside, "_old_", "_hold_", 1) }

// pgBack undoes pgFreeze from wherever it, or what came after it, stopped.
func (e *dbEngine) pgBack(db, aside string) error {
	hold := pgHold(aside)
	rows, err := e.sql("", "SELECT datname, coalesce(shobj_description(oid, 'pg_database'), '') = "+sqlText(hold)+" FROM pg_database;")
	if err != nil {
		return err
	}
	held, taken, waiting := "", false, false
	for _, r := range rows {
		switch {
		case len(r) != 2:
		case r[1] == "t" || r[0] == hold:
			held = r[0]
		case r[0] == db:
			taken = true
		case r[0] == aside:
			waiting = true
		}
	}
	q := ""
	if waiting && !taken {
		q = "ALTER DATABASE " + pgIdent(aside) + " ALLOW_CONNECTIONS false;\n" + pgTerminate + sqlText(aside) + ";\nBEGIN;\n"
		if held == db {
			q += "ALTER DATABASE " + pgIdent(db) + " RENAME TO " + pgIdent(hold) + ";\n"
			held = hold
		}
		q += "ALTER DATABASE " + pgIdent(aside) + " RENAME TO " + pgIdent(db) + ";\nCOMMIT;\n"
		taken = true
	}
	if taken {
		q += "ALTER DATABASE " + pgIdent(db) + " ALLOW_CONNECTIONS true;\n"
	}
	if held != "" {
		q += "DROP DATABASE " + pgIdent(held) + ";\n"
	}
	if q != "" {
		_, err = e.sql("", q)
	}
	return err
}

// pgSwap gives target the name, rights and settings of db, which waits under
// the name aside, while the placeholder has the name itself.
func (e *dbEngine) pgSwap(db, aside, target string) error {
	limit, err := e.sql("", "SELECT datconnlimit FROM pg_database WHERE datname = "+sqlText(aside)+";")
	if err != nil || len(limit) != 1 {
		return errors.Join(err, errIf(err == nil, "the database is gone"))
	}
	acl, err := e.sql("", `SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(a.grantee)) END, a.privilege_type, a.is_grantable
 FROM pg_database d, aclexplode(d.datacl) a WHERE d.datname = `+sqlText(aside)+";")
	if err != nil {
		return err
	}
	q := ""
	if len(acl) > 0 {
		q += "REVOKE ALL ON DATABASE " + pgIdent(target) + " FROM PUBLIC;\n"
	}
	for _, a := range acl {
		if len(a) == 3 {
			q += "GRANT " + a[1] + " ON DATABASE " + pgIdent(target) + " TO " + a[0]
			if a[2] == "t" {
				q += " WITH GRANT OPTION"
			}
			q += ";\n"
		}
	}
	_, err = e.sql("", pgTerminate+sqlText(target)+";\nBEGIN;\n"+q+
		"UPDATE pg_db_role_setting SET setdatabase = (SELECT oid FROM pg_database WHERE datname = "+sqlText(target)+")"+
		" WHERE setdatabase = (SELECT oid FROM pg_database WHERE datname = "+sqlText(aside)+");\n"+
		"ALTER DATABASE "+pgIdent(target)+" CONNECTION LIMIT "+limit[0][0]+";\n"+
		"ALTER DATABASE "+pgIdent(db)+" RENAME TO "+pgIdent(pgHold(aside))+";\n"+
		"ALTER DATABASE "+pgIdent(target)+" RENAME TO "+pgIdent(db)+";\nCOMMIT;")
	return err
}

// --------------------------------------------------- MariaDB, MySQL restore

// MySQL cannot rename a database, so the restore happens in place, and the
// safety copy goes back in if it fails.
func (m *dbManager) myRestore(ctx context.Context, j *dbJob, e *dbEngine, f *dbFile, req shared.DBRestoreRequest) (err error) {
	create := "CREATE DATABASE " + myIdent(req.Database)
	asRoot := func(ctx context.Context, f *dbFile, db string) error { return e.load(ctx, j, f, db) }
	load, loader := asRoot, ""
	if !m.own(f.path, f.meta) {
		loader = dbLoaderPrefix + dbRandom(4)
		if err := m.mark(j, func(k *dbMark) { k.Loader = loader }); err != nil {
			return err
		}
		// Runs last, when it is known what is left in the database.
		defer func() { _ = e.myDropLoader(loader) }()
		as, err := e.myLoader(loader)
		if err != nil {
			return err
		}
		load = func(ctx context.Context, f *dbFile, db string) error { return e.myLoadAs(ctx, j, as, f, db) }
	}
	// The data is in by now, so trouble with rights must not take it out again.
	loaded := func() error {
		err := errors.Join(e.myKeepLoaders(req.Database, req.Database), e.mySweepLoaders(req.Database, loader), m.mySettle(j, e))
		if err != nil {
			return fmt.Errorf("the backup is restored, but not all rights could be set: %w", err)
		}
		return nil
	}
	if !req.Replace {
		m.phase(j, "load")
		if _, err := e.sql("", create+" CHARACTER SET utf8mb4;"); err != nil {
			return err
		}
		if err := load(ctx, f, req.Database); err != nil {
			dropErr := e.myDrop(req.Database)
			_ = e.mySweepLoaders(req.Database, loader)
			return errors.Join(err, dropErr)
		}
		return loaded()
	}
	rows, err := e.sql("", "SELECT default_character_set_name, default_collation_name FROM information_schema.schemata WHERE schema_name = "+sqlText(req.Database)+";")
	if err != nil || len(rows) != 1 || len(rows[0]) != 2 {
		return errors.Join(err, errIf(err == nil, "the database is gone"))
	}
	create += " CHARACTER SET " + rows[0][0] + " COLLATE " + rows[0][1] + ";"
	// trial loads a file into a database of its own.
	trial := func(f *dbFile, load func(context.Context, *dbFile, string) error) error {
		name := "beacle_restore_" + dbRandom(4)
		if err := m.mark(j, func(k *dbMark) { k.Trial = name }); err != nil {
			return err
		}
		if _, err := e.sql("", "CREATE DATABASE "+myIdent(name)+";"); err != nil {
			return err
		}
		on := *f
		on.trialOf = req.Database
		err := load(ctx, &on, name)
		if err == nil {
			// While failing is still harmless.
			err = e.myKeepLoaders(name, req.Database)
		}
		err = errors.Join(err, e.myDrop(name))
		_ = e.mySweepLoaders(name, loader)
		return err
	}
	// A trial load proves the file works before the real data is dropped. A file
	// that names this database would write to it already then.
	if len(f.dbs) == 0 {
		m.phase(j, "load")
		if err := trial(f, load); err != nil {
			return fmt.Errorf("nothing was replaced: %w", err)
		}
	}
	m.phase(j, "copy")
	thaw, since, err := m.myFreeze(ctx, j, e, req.Database)
	if err != nil {
		return fmt.Errorf("nothing was replaced: %w", err)
	}
	half := false // neither the new nor the old data is in
	defer func() {
		if !half {
			err = errors.Join(err, thaw())
		}
	}()
	safe, err := m.dumpToFile(ctx, j, e, req.Database, req.Database, shared.DBBackupBeforeRestore, "")
	if err != nil {
		return fmt.Errorf("could not save the current state first, so nothing was replaced: %w", err)
	}
	// It is about to be the only copy, so it has to load too.
	if free, _ := diskFree(e.DataMount); free < uint64(safe.RawSize)*3/2+dbKeepFree {
		return fmt.Errorf("nothing was replaced: not enough free disk space to try the safety copy, which has %d MB unpacked", safe.RawSize>>20)
	}
	if err := trial(&dbFile{path: safe.Path}, asRoot); err != nil {
		return fmt.Errorf("the safety copy of the current state does not load, so nothing was replaced: %w", err)
	}
	if err := e.myUntouched(req.Database, since); err != nil {
		return fmt.Errorf("nothing was replaced: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := m.mark(j, func(k *dbMark) { k.Safe, k.Create = safe.Path, create }); err != nil {
		return fmt.Errorf("nothing was replaced: %w", err)
	}
	m.phase(j, "swap")
	err = e.myRefill(req.Database, create)
	if err == nil {
		err = load(ctx, f, req.Database)
	}
	if err != nil {
		if back := m.mySwapBack(context.Background(), j, e, safe.Path, create); back != nil {
			half = true
			_ = m.mark(j, func(k *dbMark) { k.Failed = true })
			return fmt.Errorf("the restore failed (%w) and putting the old state back failed too (%w). %s", err, back, j.note.byHand())
		}
		_ = m.mark(j, func(k *dbMark) { k.Safe = "" })
		if ctx.Err() != nil {
			return errors.New("cancelled, and the old state was put back from the safety copy")
		}
		return fmt.Errorf("the restore failed, so the old state was put back from the safety copy: %w", err)
	}
	if err := m.mark(j, func(k *dbMark) { k.Safe = "" }); err != nil {
		// With the old note an agent that stops now would undo the restore.
		_ = os.Remove(m.markFile(j.ID))
	}
	return loaded()
}

func (e *dbEngine) myDrop(db string) error {
	_, err := e.sqlFor(dbDropTimeout, "", "DROP DATABASE IF EXISTS "+myIdent(db)+";")
	return err
}

// myRefill empties a database.
func (e *dbEngine) myRefill(db, create string) error {
	_, err := e.sqlFor(dbDropTimeout, "", "DROP DATABASE IF EXISTS "+myIdent(db)+";\n"+create)
	return err
}

// mySwapBack puts a safety copy back in place of a half loaded database.
func (m *dbManager) mySwapBack(ctx context.Context, j *dbJob, e *dbEngine, safe, create string) error {
	if err := unchangedBackup(safe); err != nil {
		return err
	}
	// The server goes on with the last statement of a client that is gone, and
	// that must not land in the new database.
	if err := e.myKick(ctx, "db = "+sqlText(j.Database), 10*time.Minute); err != nil {
		return err
	}
	if err := e.myRefill(j.Database, create); err != nil {
		return err
	}
	if err := e.load(ctx, j, &dbFile{path: safe}, j.Database); err != nil {
		return err
	}
	// The users the old data needs were there all along.
	_ = e.mySweepLoaders(j.Database, "")
	return nil
}

func unchangedBackup(p string) error {
	b, ok := readMeta(p)
	if !ok {
		return fmt.Errorf("the safety copy %s is gone", p)
	}
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, f); err != nil {
		return err
	}
	return errIf(hex.EncodeToString(sum.Sum(nil)) != b.SHA256, "the safety copy "+p+" is damaged")
}

// mySettle ends what earlier replacements of this database left half done, now
// that it is whole or gone: their accounts may sign in again.
func (m *dbManager) mySettle(j *dbJob, e *dbEngine) error {
	found, _ := filepath.Glob(m.markFile("*"))
	for _, file := range found {
		var k dbMark
		b, err := os.ReadFile(file)
		if err != nil || json.Unmarshal(b, &k) != nil || k.Job.ID == j.ID || k.Safe == "" || k.Job.Engine != e.ID || k.Job.Database != j.Database {
			continue
		}
		if len(k.Accounts) > 0 {
			if _, err := e.sql("", myLock(k.Accounts, "UNLOCK")); err != nil {
				return err
			}
		}
		_ = os.Remove(file)
	}
	return nil
}

// myAccounts lists who can use a database: rights on it or on everything, their
// own or through roles. The account Beacle itself is signed in as stays out.
func (e *dbEngine) myAccounts(db string) ([][]string, error) {
	locked := "u.account_locked = 'Y'"
	where, args := "table_name = 'user' AND column_name = 'account_locked'", ""
	edges := "SELECT quote(from_user), quote(from_host), quote(to_user), quote(to_host) FROM mysql.role_edges;"
	if e.Name == "MariaDB" {
		where = "table_name = 'global_priv'"
		locked = "EXISTS (SELECT 1 FROM mysql.global_priv g WHERE g.user = u.user AND g.host = u.host AND json_value(g.priv, '$.account_locked') IN ('1', 'true'))"
		edges = "SELECT quote(role), quote(''), quote(user), quote(host) FROM mysql.roles_mapping;"
	}
	// MariaDB before 10.4 and MySQL before 5.7.6 cannot lock an account.
	rows, err := e.sql("", "SELECT count(*) FROM information_schema.columns WHERE table_schema = 'mysql' AND "+where+";")
	if err != nil || len(rows) != 1 || rows[0][0] == "0" {
		return nil, err
	}
	for _, t := range []string{"db", "tables_priv", "procs_priv"} {
		args += " OR EXISTS (SELECT 1 FROM mysql." + t + " p WHERE p.user = u.user AND p.host = u.host AND " + sqlText(db) + " LIKE p.db)"
	}
	users, err := e.sql("", `SELECT quote(u.user), quote(u.host),
 'Y' IN (u.insert_priv, u.update_priv, u.delete_priv, u.create_priv, u.drop_priv, u.alter_priv)`+args+`,
 u.user <> '' AND u.host <> '' AND concat(u.user, '@', u.host) <> current_user() AND NOT `+locked+`
 AND left(u.user, `+strconv.Itoa(len(dbLoaderPrefix))+`) <> '`+dbLoaderPrefix+`'
 AND u.user <> 'debian-sys-maint' AND u.user NOT LIKE 'mysql.%' AND u.user NOT LIKE 'mariadb.%'
 FROM mysql.user u;`)
	if err != nil {
		return nil, err
	}
	// MySQL 5.7 has no roles.
	roles, err := e.sql("", edges)
	if err != nil && !strings.Contains(err.Error(), "doesn't exist") {
		return nil, err
	}
	return myLockable(users, roles), nil
}

// myLockable picks from (user, host, has rights, may be locked) rows those with
// rights, also handed on by (role, host, user, host) rows.
func myLockable(users, roles [][]string) [][]string {
	has := map[string]bool{}
	for _, u := range users {
		if len(u) == 4 && u[2] == "1" {
			has[u[0]+"@"+u[1]] = true
		}
	}
	for again := true; again; {
		again = false
		for _, r := range roles {
			if len(r) == 4 && has[r[0]+"@"+r[1]] && !has[r[2]+"@"+r[3]] {
				has[r[2]+"@"+r[3]], again = true, true
			}
		}
	}
	var out [][]string
	for _, u := range users {
		if len(u) == 4 && u[3] == "1" && (has[u[0]+"@"+u[1]] || has["'PUBLIC'@''"]) {
			out = append(out, u[:2])
		}
	}
	return out
}

// myAlone makes sure nobody works in the database after everyone who can be
// locked out is. What is left is an app signed in as root, like Beacle itself.
func (e *dbEngine) myAlone(db string) error {
	look := "SELECT DISTINCT user FROM information_schema.processlist WHERE id <> connection_id() AND command <> 'Daemon' AND db = " + sqlText(db) + ";\nDO sleep(0.01);\n"
	rows, err := e.sql("", strings.Repeat(look, 100))
	if err == nil && len(rows) > 0 {
		err = fmt.Errorf("an app is using %s as %s, an account Beacle cannot lock out, so what it saves now could be lost. Stop that app first, or give it its own user", db, rows[0][0])
	}
	return err
}

// myUntouched is the last look before data is dropped: whether something was
// saved since the apps were locked out. It also sees an app that never picks a
// database or connects as root only for a moment.
// shortcut: memory tables and engines that keep no time of change are not seen, and a write in the last few milliseconds is not either; a second admin account for Beacle would close that
func (e *dbEngine) myUntouched(db, since string) error {
	if err := e.myAlone(db); err != nil {
		return err
	}
	keep := ""
	if e.Name == "MySQL" && !strings.HasPrefix(e.Version, "5.") {
		keep = "SET SESSION information_schema_stats_expiry = 0;\n"
	}
	rows, err := e.sql("", keep+"SELECT table_name FROM information_schema.tables WHERE table_schema = "+sqlText(db)+" AND update_time >= "+sqlText(since)+" LIMIT 1;")
	if err == nil && len(rows) > 0 {
		err = fmt.Errorf("something saved to %s.%s in the meantime with an account Beacle cannot lock out, probably an app signed in as root. Stop that app first, or give it its own user", db, rows[0][0])
	}
	return err
}

const dbStillLocked = "still locked"

func myLock(accounts []string, how string) string {
	q := ""
	for _, a := range accounts {
		q += "ALTER USER IF EXISTS " + a + " ACCOUNT " + how + ";\n"
	}
	return q
}

// myFreeze keeps apps out of a database until the returned func is called, so
// nothing they save falls between the safety copy and the replacement. MySQL
// has no such switch for one database, only for accounts. The second value is
// the database's time from which nothing more may be saved.
func (m *dbManager) myFreeze(ctx context.Context, j *dbJob, e *dbEngine, db string) (func() error, string, error) {
	rows, err := e.myAccounts(db)
	if err != nil {
		return nil, "", err
	}
	var accounts, users []string
	for _, r := range rows {
		if len(r) == 2 {
			accounts, users = append(accounts, r[0]+"@"+r[1]), append(users, r[0])
		}
	}
	if err := m.mark(j, func(k *dbMark) { k.Accounts = accounts }); err != nil {
		return nil, "", err
	}
	thaw := m.thaw("these accounts are "+dbStillLocked+": "+strings.Join(accounts, ", "), func() error {
		if len(accounts) == 0 {
			return nil
		}
		_, err := e.sql("", myLock(accounts, "UNLOCK"))
		return err
	})
	if len(accounts) > 0 {
		if _, err = e.sql("", myLock(accounts, "LOCK")); err == nil {
			err = e.myKick(ctx, "user IN ("+strings.Join(users, ", ")+")", time.Minute)
		}
	}
	if err == nil {
		// Takes over a second, so what came before the lock is older.
		err = e.myAlone(db)
	}
	var now [][]string
	if err == nil {
		now, err = e.sql("", "SELECT now();")
	}
	if err != nil || len(now) != 1 {
		return nil, "", errors.Join(err, thaw())
	}
	return thaw, now[0][0], nil
}

// myKick ends the connections there are now that match only. A lock on an
// account only stops new ones.
func (e *dbEngine) myKick(ctx context.Context, only string, limit time.Duration) error {
	for end := time.Now().Add(limit); ; {
		rows, err := e.sql("", "SELECT id FROM information_schema.processlist WHERE id <> connection_id() AND "+only+";")
		if err != nil || len(rows) == 0 {
			return err
		}
		if time.Now().After(end) || ctx.Err() != nil {
			return errors.New("the apps using the database could not be disconnected")
		}
		// From now on only these: a locked user can have another account, for
		// another host, that is not locked and signs in again.
		ids, kill := []string{}, ""
		for _, r := range rows {
			ids, kill = append(ids, r[0]), kill+"KILL "+r[0]+";\n"
		}
		only = "id IN (" + strings.Join(ids, ", ") + ")"
		// One that ended by itself is an error here; the next round sees it.
		_, _ = e.sql("", kill)
		time.Sleep(200 * time.Millisecond)
	}
}

func (m *dbManager) deleteDatabase(e *dbEngine, db string) (shared.DBJob, error) {
	d, err := m.detail(e)
	if err != nil {
		return shared.DBJob{}, err
	}
	if err := errors.Join(errIf(db == "", "database is required"), e.mustHave(d, db, "")); err != nil {
		return shared.DBJob{}, err
	}
	return m.start(e.ID, "delete", db, func(ctx context.Context, j *dbJob) (err error) {
		m.phase(j, "copy")
		var thaw func() error
		from, since := db, ""
		if e.Kind == shared.DBPostgres {
			from, thaw, err = m.pgFreeze(j, e, db)
		} else {
			thaw, since, err = m.myFreeze(ctx, j, e, db)
		}
		if err != nil {
			return fmt.Errorf("nothing was deleted: %w", err)
		}
		defer func() { err = errors.Join(err, thaw()) }()
		if _, err := m.dumpToFile(ctx, j, e, db, from, shared.DBBackupBeforeDelete, ""); err != nil {
			return fmt.Errorf("could not back it up first, so nothing was deleted: %w", err)
		}
		m.phase(j, "drop")
		if e.Kind == shared.DBPostgres {
			return e.pgDrop(from)
		}
		if err := e.myUntouched(db, since); err != nil {
			return fmt.Errorf("nothing was deleted: %w", err)
		}
		if err := e.myDrop(db); err != nil {
			return err
		}
		// A new database of this name must not be open to users of the old one.
		if err := errors.Join(e.mySweepLoaders(db, ""), m.mySettle(j, e)); err != nil {
			return fmt.Errorf("the database is deleted, but not all rights on it: %w", err)
		}
		return nil
	})
}

// ------------------------------------------------------------ interruptions

// dbMark notes on disk that a database is closed to apps or half replaced, in
// case the agent or the server stops right then. Each job has its own.
type dbMark struct {
	Job shared.DBJob `json:"job"`
	// Aside is the name a PostgreSQL database has for the time being.
	Aside string `json:"aside,omitempty"`
	// Accounts locked for the time being, quoted for SQL.
	Accounts []string `json:"accounts,omitempty"`
	// Trial is a database made only to load a file into.
	Trial string `json:"trial,omitempty"`
	// Loader is the user made to load a file without administrator rights.
	Loader string `json:"loader,omitempty"`
	// Safe is the safety copy of a MySQL database that is being replaced, from
	// just before it is dropped until the new data is in. Create makes it anew.
	Safe   string `json:"safe,omitempty"`
	Create string `json:"create,omitempty"`
	// Failed says putting Safe back did not work. Someone may have repaired the
	// database by hand since, so it is not tried again.
	Failed bool `json:"failed,omitempty"`
}

func (k dbMark) byHand() string {
	s := "The data is in the safety copy " + k.Safe + ": restore it over " + k.Job.Database
	if len(k.Accounts) > 0 {
		s += ". Until then these accounts are " + dbStillLocked + ", so no app saves to the incomplete database: " + strings.Join(k.Accounts, ", ")
	}
	return s
}

func (m *dbManager) markFile(id string) string {
	return filepath.Join(m.cfg.StateDir(), "db-interrupted-"+id+".json")
}

func (m *dbManager) mark(j *dbJob, set func(k *dbMark)) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	set(&j.note)
	j.note.Job = j.DBJob
	b, _ := json.Marshal(j.note)
	return os.WriteFile(m.markFile(j.ID), b, 0o600)
}

// thaw wraps what lets apps back in: it keeps trying for half a minute. When
// that is not enough, the mark stays for the next start.
func (m *dbManager) thaw(what string, undo func() error) func() error {
	return func() error {
		var err error
		for try := range 15 {
			if try > 0 {
				time.Sleep(2 * time.Second)
			}
			if err = undo(); err == nil {
				return nil
			}
		}
		return fmt.Errorf("%s; restart the Beacle agent to undo that (%w)", what, err)
	}
}

func (m *dbManager) recoverInterrupted() {
	// Nothing is being written yet, so these are from before.
	for _, dir := range m.backupDirs() {
		old, _ := os.ReadDir(dir)
		for _, f := range old {
			if dbPartName.MatchString(f.Name()) {
				_ = os.Remove(filepath.Join(dir, f.Name()))
			}
		}
	}
	found, _ := filepath.Glob(m.markFile("*"))
	for _, file := range found {
		b, err := os.ReadFile(file)
		var k dbMark
		if err != nil || json.Unmarshal(b, &k) != nil {
			continue
		}
		k.Job.Running, k.Job.Ended = false, time.Now().UTC()
		k.Job.Error = "the agent stopped in the middle; if data is missing, restore the newest safety copy of " + k.Job.Database
		ctx, cancel := context.WithCancel(context.Background())
		j := &dbJob{DBJob: k.Job, cancel: cancel, note: k}
		if k.Failed {
			j.Error = "This database could not be put back. " + k.byHand()
			m.jobs = append(m.jobs, j)
			continue
		}
		if k.Safe != "" {
			// Running, so nothing else is started on this server meanwhile.
			j.Running, j.Ended, j.Error, j.Phase = true, time.Time{}, "", "swap"
		}
		m.jobs = append(m.jobs, j)
		go m.undo(ctx, j, file, k)
	}
}

// myPutBack finishes what an agent that stopped while it replaced a database
// left: the old state goes back in before anyone may sign in again.
func (m *dbManager) myPutBack(ctx context.Context, j *dbJob, e *dbEngine, k dbMark) error {
	open, err := e.myAccounts(k.Job.Database)
	if err != nil {
		return err
	}
	for _, a := range open {
		if len(a) == 2 && slices.Contains(k.Accounts, a[0]+"@"+a[1]) {
			return fmt.Errorf("%w: the account %s@%s was unlocked in the meantime, so someone may have repaired the database", errNotAgain, a[0], a[1])
		}
	}
	return m.mySwapBack(ctx, j, e, k.Safe, k.Create)
}

var errNotAgain = errors.New("left as it is")

func (m *dbManager) undo(ctx context.Context, j *dbJob, file string, k dbMark) {
	end := func(msg string) {
		m.update(j, func() {
			if j.Running {
				j.Running, j.Ended, j.Error = false, time.Now().UTC(), msg
			}
		})
	}
	tries := 0
	// A half replaced database is waited for however long its server is down;
	// nothing else may be started on it meanwhile.
	for i := 0; i < 60 || k.Safe != ""; i++ {
		if ctx.Err() != nil {
			_ = m.mark(j, func(n *dbMark) { n.Failed = true })
			end("cancelled before the old state was put back. " + k.byHand())
			return
		}
		e, err := m.engine(k.Job.Engine)
		if err == nil && k.Safe != "" {
			if err = e.summary(); err == nil {
				tries++
				err = m.myPutBack(ctx, j, e, k)
			}
			if err == nil {
				_ = m.mark(j, func(n *dbMark) { n.Safe = "" })
				k.Safe = ""
				end("the agent stopped while it replaced this database, so the old state was put back from the safety copy")
			} else if tries == 3 || ctx.Err() != nil || errors.Is(err, errNotAgain) {
				_ = m.mark(j, func(n *dbMark) { n.Failed = true })
				end("the agent stopped while it replaced this database, and the old state could not be put back (" + err.Error() + "). " + k.byHand())
				return
			}
		}
		if err == nil && k.Aside != "" {
			err = e.pgBack(k.Job.Database, k.Aside)
		}
		if err == nil && strings.HasPrefix(k.Trial, "beacle_restore_") {
			if e.Kind == shared.DBPostgres {
				err = e.pgDrop(k.Trial)
			} else {
				err = e.myDrop(k.Trial)
			}
		}
		if err == nil && strings.HasPrefix(k.Loader, dbLoaderPrefix) {
			if e.Kind == shared.DBPostgres {
				err = e.pgDropLoader(k.Loader)
			} else {
				err = e.myDropLoader(k.Loader)
			}
		}
		if err == nil && len(k.Accounts) > 0 {
			_, err = e.sql("", myLock(k.Accounts, "UNLOCK"))
		}
		if err == nil {
			_ = os.Remove(file)
			return
		}
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
		}
	}
}

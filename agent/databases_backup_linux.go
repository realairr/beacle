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
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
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

// dump writes db as gzipped SQL and describes it.
func (m *dbManager) dump(ctx context.Context, j *dbJob, e *dbEngine, db, reason string, w io.Writer) (*shared.DBBackup, error) {
	args := []string{"-w", "-d", pgConn(db)}
	if e.Kind == shared.DBMySQL {
		args = []string{"--single-transaction", "--quick", "--routines", "--events", "--hex-blob", "--default-character-set=utf8mb4"}
		if e.Name == "MySQL" {
			args = append(args, "--no-tablespaces", "--set-gtid-purged=OFF")
		}
		args = append(args, "--", db)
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
	dbFileName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,150}\.sql\.gz$`)
)

func dbBadDir(dir string) bool {
	return dir == "/" || slices.ContainsFunc([]string{"/proc", "/sys", "/dev", "/run", "/boot", "/etc"}, func(bad string) bool {
		return dir == bad || strings.HasPrefix(dir, bad+"/")
	})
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
	if m.cfg.DisableFiles && dir != shared.DBBackupDir {
		return "", errors.New("file access is disabled on this server; only " + shared.DBBackupDir + " can be used")
	}
	if dir == "/" {
		return "", errors.New("choose a folder, not the whole disk")
	}
	if dbBadDir(dir) {
		return "", fmt.Errorf("%s is not a place for backups", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	// A link must not lead to one of those either.
	if real, err := filepath.EvalSymlinks(dir); err != nil || dbBadDir(real) {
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

func (m *dbManager) dumpToFile(ctx context.Context, j *dbJob, e *dbEngine, db, reason, dir string) (*shared.DBBackup, error) {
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
	b, err := m.dump(ctx, j, e, db, reason, &diskWriter{f: f})
	if err != nil {
		return nil, err
	}
	if err := finishPart(f, b); err != nil {
		return nil, err
	}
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
			_, err := m.dumpToFile(ctx, j, e, req.Database, shared.DBBackupManual, req.Dir)
			return err
		}
		b, err := sendBackup(ctx, *req.Send, func(w io.Writer) (*shared.DBBackup, error) {
			return m.dump(ctx, j, e, req.Database, shared.DBBackupManual, w)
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
	return errors.Join(os.Remove(b.Path), os.Remove(b.Path+".json"))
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
		in.f = f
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
		f, err := checkDBFile(ctx, p, &j.bytes)
		if err != nil {
			return err
		}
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
	if err != nil {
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
	meta  *shared.DBBackup
}

func (f *dbFile) open() (io.Reader, *os.File, error) {
	h, err := os.Open(f.path)
	if err != nil {
		return nil, nil, err
	}
	br := bufio.NewReaderSize(h, 256<<10)
	if magic, _ := br.Peek(2); len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			_ = h.Close()
			return nil, nil, err
		}
		return gz, h, nil
	}
	return br, h, nil
}

var (
	pgRoleLine  = regexp.MustCompile(`^(?:ALTER .* OWNER TO|GRANT .* TO|REVOKE .* FROM|SET SESSION AUTHORIZATION) ("(?:[^"]|"")+"|[a-z_][a-z0-9_$]*)(?: WITH GRANT OPTION)?;`)
	pgForRole   = regexp.MustCompile(`^ALTER DEFAULT PRIVILEGES FOR ROLE ("(?:[^"]|"")+"|[a-z_][a-z0-9_$]*) .* (?:TO|FROM) ("(?:[^"]|"")+"|[a-z_][a-z0-9_$]*);`)
	wholeDBLine = regexp.MustCompile(`(?i)^(?:/\*!\d+ )?(?:USE |(?:CREATE|DROP|ALTER) DATABASE )|^\\(?:connect|c) `)
)

// check reads the whole file before anything is touched: that it unpacks, is
// complete, is for this kind of engine and holds one database, not commands
// that would switch to another one halfway.
func checkDBFile(ctx context.Context, p string, count *atomic.Int64) (*dbFile, error) {
	f := &dbFile{path: p}
	st, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() == 0 {
		return nil, errors.New("this is not a backup file")
	}
	if meta, ok := readMeta(p); ok {
		f.meta = meta
		h, err := os.Open(p)
		if err != nil {
			return nil, err
		}
		sum := sha256.New()
		_, err = io.Copy(sum, h)
		_ = h.Close()
		if err != nil {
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
	br := bufio.NewReaderSize(r, 256<<10)
	head, _ := br.Peek(16 << 10)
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
	complete, inCopy, start := false, false, true
	roles := map[string]bool{}
	for {
		// Rows can be megabytes long; only the start of a line matters.
		chunk, err := br.ReadSlice('\n')
		f.raw += int64(len(chunk))
		count.Add(int64(len(chunk)))
		if start && len(chunk) > 0 {
			line := bytes.TrimRight(chunk, "\r\n")
			switch {
			case inCopy:
				inCopy = string(line) != `\.`
			case f.kind == shared.DBPostgres && bytes.HasPrefix(line, []byte("COPY ")) && bytes.HasSuffix(line, []byte(" FROM stdin;")):
				inCopy = true
			case bytes.HasPrefix(line, []byte("-- Dump completed")), bytes.HasPrefix(line, []byte("-- PostgreSQL database dump complete")):
				complete = true
			case len(line) < 4096 && wholeDBLine.Match(line):
				return nil, errors.New("this file names its own database (" + string(line[:min(len(line), 60)]) + "), so it could overwrite another one; make it again without --databases or -C")
			case f.kind == shared.DBPostgres && len(line) < 4096:
				for _, re := range []*regexp.Regexp{pgForRole, pgRoleLine} {
					if hit := re.FindSubmatch(line); hit != nil {
						for _, role := range hit[1:] {
							roles[string(role)] = true
						}
						break
					}
				}
			}
		}
		start = !errors.Is(err, bufio.ErrBufferFull)
		if err == io.EOF {
			break
		}
		if err != nil && start {
			return nil, fmt.Errorf("the file is damaged: %w", err)
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	if own && !complete {
		return nil, errors.New("the file is cut off: its end is missing")
	}
	for r := range roles {
		if r != "PUBLIC" && r != "CURRENT_USER" && r != "SESSION_USER" {
			f.roles = append(f.roles, r)
		}
	}
	slices.Sort(f.roles)
	return f, nil
}

func (e *dbEngine) load(ctx context.Context, j *dbJob, f *dbFile, db string) error {
	r, h, err := f.open()
	if err != nil {
		return err
	}
	defer h.Close()
	c, err := e.cmd(ctx, "client", e.clientArgs(db)...)
	if err != nil {
		return err
	}
	var stderr tail
	c.Stdin, c.Stderr = io.TeeReader(r, countWriter{io.Discard, &j.bytes}), &stderr
	if err := c.Run(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return stderr.err(err)
	}
	return nil
}

func (m *dbManager) restore(e *dbEngine, req shared.DBRestoreRequest) (shared.DBJob, error) {
	none := shared.DBJob{}
	p := filepath.Clean(req.Path)
	if !strings.HasPrefix(p, "/") {
		return none, errors.New("the path to the file has to be a full path")
	}
	if m.cfg.DisableFiles && filepath.Dir(p) != shared.DBBackupDir && filepath.Dir(p) != dbIncomingDir {
		return none, errors.New("file access is disabled on this server")
	}
	if _, err := os.Stat(p); err != nil {
		return none, err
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
		f, err := checkDBFile(ctx, p, &j.bytes)
		if err != nil {
			return err
		}
		if f.kind != "" && f.kind != e.Kind {
			return fmt.Errorf("this file is from another kind of database, not from %s", e.Name)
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
	_, err := e.sql("", pgTerminate+sqlText(db)+";\nDROP DATABASE IF EXISTS "+pgIdent(db)+";")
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

func (m *dbManager) pgRestore(ctx context.Context, j *dbJob, e *dbEngine, f *dbFile, d shared.DBDetail, req shared.DBRestoreRequest) error {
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
	if err != nil {
		return err
	}
	// The data goes into a new database first. Until the swap at the end
	// nothing has happened to the one being replaced.
	m.phase(j, "load")
	if err := e.pgCreateLike(target, like); err != nil {
		return err
	}
	if err := e.load(ctx, j, f, target); err != nil {
		return errors.Join(err, e.pgDrop(target))
	}
	if _, err := e.sql(target, "ANALYZE;"); err != nil {
		// Only statistics; the server gathers them by itself later.
		_ = err
	}
	if !req.Replace {
		return nil
	}
	m.phase(j, "copy")
	unfreeze, limit, err := m.pgFreeze(j, e, req.Database)
	if err != nil {
		return errors.Join(err, e.pgDrop(target))
	}
	defer unfreeze()
	if _, err := m.dumpToFile(ctx, j, e, req.Database, shared.DBBackupBeforeRestore, ""); err != nil {
		return errors.Join(fmt.Errorf("could not save the current state first, so nothing was replaced: %w", err), e.pgDrop(target))
	}
	m.phase(j, "swap")
	if err := e.pgSwap(req.Database, target, limit); err != nil {
		return errors.Join(fmt.Errorf("nothing was replaced: %w", err), e.pgDrop(target))
	}
	return nil
}

// pgFreeze disconnects apps and keeps them out, so the safety copy holds
// everything they saved. The returned func lets them back in.
func (m *dbManager) pgFreeze(j *dbJob, e *dbEngine, db string) (func(), string, error) {
	rows, err := e.sql("", "SELECT datconnlimit FROM pg_database WHERE datname = "+sqlText(db)+";")
	if err != nil || len(rows) != 1 {
		return nil, "", errors.Join(err, errIf(err == nil, "the database is gone"))
	}
	limit := rows[0][0]
	m.mark(j, limit)
	_, err = e.sql("", "ALTER DATABASE "+pgIdent(db)+" CONNECTION LIMIT 0;\n"+pgTerminate+sqlText(db)+";")
	undo := func() {
		// After a swap this name is the restored database, which already has
		// its limit back; setting it again changes nothing.
		_, err := e.sql("", pgLimit(db, limit))
		if err == nil || strings.Contains(err.Error(), "does not exist") {
			m.unmark()
		}
	}
	if err != nil {
		undo()
		return nil, "", err
	}
	return undo, limit, nil
}

func pgLimit(db, limit string) string {
	return "ALTER DATABASE " + pgIdent(db) + " CONNECTION LIMIT " + limit + ";"
}

// pgSwap gives target the name, rights and settings of db and drops the old
// one. Renames are transactional: either both happen or neither.
func (e *dbEngine) pgSwap(db, target, limit string) error {
	acl, err := e.sql("", `SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(a.grantee)) END, a.privilege_type, a.is_grantable
 FROM pg_database d, aclexplode(d.datacl) a WHERE d.datname = `+sqlText(db)+";")
	if err != nil {
		return err
	}
	old := "beacle_old_" + dbRandom(4)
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
	q += "UPDATE pg_db_role_setting SET setdatabase = (SELECT oid FROM pg_database WHERE datname = " + sqlText(target) + ")" +
		" WHERE setdatabase = (SELECT oid FROM pg_database WHERE datname = " + sqlText(db) + ");\n" +
		"ALTER DATABASE " + pgIdent(db) + " RENAME TO " + pgIdent(old) + ";\n" +
		"ALTER DATABASE " + pgIdent(target) + " RENAME TO " + pgIdent(db) + ";\n" + pgLimit(db, limit) + "\n"
	for try := 0; ; try++ {
		// An app signed in as a superuser ignores the limit and can come back
		// between the two steps.
		_, err = e.sql("", pgTerminate+sqlText(db)+" OR datname = "+sqlText(target)+";\nBEGIN;\n"+q+"COMMIT;")
		if err == nil {
			break
		}
		if try == 4 || !strings.Contains(err.Error(), "being accessed") {
			return err
		}
		time.Sleep(200 * time.Millisecond)
	}
	return e.pgDrop(old)
}

// --------------------------------------------------- MariaDB, MySQL restore

// MySQL cannot rename a database, so the restore happens in place, and the
// safety copy goes back in if it fails.
func (m *dbManager) myRestore(ctx context.Context, j *dbJob, e *dbEngine, f *dbFile, req shared.DBRestoreRequest) (err error) {
	create := "CREATE DATABASE " + myIdent(req.Database)
	drop := "DROP DATABASE IF EXISTS " + myIdent(req.Database) + ";"
	if !req.Replace {
		m.phase(j, "load")
		if _, err := e.sql("", create+" CHARACTER SET utf8mb4;"); err != nil {
			return err
		}
		if err := e.load(ctx, j, f, req.Database); err != nil {
			_, dropErr := e.sql("", drop)
			return errors.Join(err, dropErr)
		}
		return nil
	}
	rows, err := e.sql("", "SELECT default_character_set_name, default_collation_name FROM information_schema.schemata WHERE schema_name = "+sqlText(req.Database)+";")
	if err != nil || len(rows) != 1 || len(rows[0]) != 2 {
		return errors.Join(err, errIf(err == nil, "the database is gone"))
	}
	create += " CHARACTER SET " + rows[0][0] + " COLLATE " + rows[0][1] + ";"
	// A trial load proves the file works before the real data is dropped.
	m.phase(j, "load")
	trial := "beacle_restore_" + dbRandom(4)
	if _, err := e.sql("", "CREATE DATABASE "+myIdent(trial)+";"); err != nil {
		return err
	}
	err = e.load(ctx, j, f, trial)
	_, dropErr := e.sql("", "DROP DATABASE IF EXISTS "+myIdent(trial)+";")
	if err = errors.Join(err, dropErr); err != nil {
		return fmt.Errorf("nothing was replaced: %w", err)
	}
	m.phase(j, "copy")
	thaw, err := m.myFreeze(ctx, j, e, req.Database)
	if err != nil {
		return fmt.Errorf("nothing was replaced: %w", err)
	}
	defer func() { err = errors.Join(err, thaw()) }()
	safe, err := m.dumpToFile(ctx, j, e, req.Database, shared.DBBackupBeforeRestore, "")
	if err != nil {
		return fmt.Errorf("could not save the current state first, so nothing was replaced: %w", err)
	}
	m.phase(j, "swap")
	fill := func(ctx context.Context, f *dbFile) error {
		if _, err := e.sql("", drop+create); err != nil {
			return err
		}
		return e.load(ctx, j, f, req.Database)
	}
	if err := fill(ctx, f); err != nil {
		if back := fill(context.Background(), &dbFile{path: safe.Path}); back != nil {
			return fmt.Errorf("the restore failed (%w) and putting the old state back failed too (%w); it is in the safety copy %s", err, back, safe.Path)
		}
		return fmt.Errorf("the restore failed, so the old state was put back from the safety copy: %w", err)
	}
	return nil
}

// myAccounts lists who can use a database: rights on it, or on everything.
// The account Beacle itself is signed in as stays out.
// shortcut: rights that come only through a role are not seen; look in mysql.role_edges and roles_mapping when someone uses them
func (e *dbEngine) myAccounts(db string) ([][]string, error) {
	locked := "u.account_locked = 'Y'"
	where, args := "table_name = 'user' AND column_name = 'account_locked'", ""
	if e.Name == "MariaDB" {
		where = "table_name = 'global_priv'"
		locked = "EXISTS (SELECT 1 FROM mysql.global_priv g WHERE g.user = u.user AND g.host = u.host AND json_value(g.priv, '$.account_locked') IN ('1', 'true'))"
	}
	// MariaDB before 10.4 and MySQL before 5.7.6 cannot lock an account.
	rows, err := e.sql("", "SELECT count(*) FROM information_schema.columns WHERE table_schema = 'mysql' AND "+where+";")
	if err != nil || len(rows) != 1 || rows[0][0] == "0" {
		return nil, err
	}
	for _, t := range []string{"db", "tables_priv"} {
		args += " OR EXISTS (SELECT 1 FROM mysql." + t + " p WHERE p.user = u.user AND p.host = u.host AND " + sqlText(db) + " LIKE p.db)"
	}
	return e.sql("", `SELECT quote(u.user), quote(u.host) FROM mysql.user u
 WHERE u.user <> '' AND u.host <> '' AND concat(u.user, '@', u.host) <> current_user() AND NOT `+locked+`
 AND u.user <> 'debian-sys-maint' AND u.user NOT LIKE 'mysql.%' AND u.user NOT LIKE 'mariadb.%'
 AND ('Y' IN (u.insert_priv, u.update_priv, u.delete_priv, u.create_priv, u.drop_priv, u.alter_priv)`+args+");")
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
// has no such switch for one database, only for accounts.
func (m *dbManager) myFreeze(ctx context.Context, j *dbJob, e *dbEngine, db string) (func() error, error) {
	rows, err := e.myAccounts(db)
	if err != nil {
		return nil, err
	}
	var accounts, users []string
	for _, r := range rows {
		if len(r) == 2 {
			accounts, users = append(accounts, r[0]+"@"+r[1]), append(users, r[0])
		}
	}
	m.mark(j, "", accounts...)
	thaw := func() error {
		var err error
		for try := range 15 {
			if try > 0 {
				time.Sleep(2 * time.Second)
			}
			if _, err = e.sql("", myLock(accounts, "UNLOCK")); err == nil {
				m.unmark()
				return nil
			}
		}
		return fmt.Errorf("these accounts are %s: %s; restart the Beacle agent to unlock them (%w)", dbStillLocked, strings.Join(accounts, ", "), err)
	}
	if len(accounts) == 0 {
		return thaw, nil
	}
	_, err = e.sql("", myLock(accounts, "LOCK"))
	if err == nil {
		err = e.myKick(ctx, users)
	}
	if err != nil {
		return nil, errors.Join(err, thaw())
	}
	return thaw, nil
}

// myKick ends the connections these users have now. A lock only stops new ones.
func (e *dbEngine) myKick(ctx context.Context, users []string) error {
	only := "user IN (" + strings.Join(users, ", ") + ")"
	for end := time.Now().Add(time.Minute); ; {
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
		if e.Kind == shared.DBPostgres {
			unfreeze, _, err := m.pgFreeze(j, e, db)
			if err != nil {
				return err
			}
			defer unfreeze()
		} else {
			var thaw func() error
			if thaw, err = m.myFreeze(ctx, j, e, db); err != nil {
				return fmt.Errorf("nothing was deleted: %w", err)
			}
			defer func() { err = errors.Join(err, thaw()) }()
		}
		if _, err := m.dumpToFile(ctx, j, e, db, shared.DBBackupBeforeDelete, ""); err != nil {
			return fmt.Errorf("could not back it up first, so nothing was deleted: %w", err)
		}
		m.phase(j, "drop")
		if e.Kind == shared.DBPostgres {
			return e.pgDrop(db)
		}
		_, err = e.sql("", "DROP DATABASE "+myIdent(db)+";")
		return err
	})
}

// ------------------------------------------------------------ interruptions

// mark notes on disk that a database is closed to apps or half replaced, in
// case the agent or the server stops right then.
type dbMark struct {
	Job   shared.DBJob `json:"job"`
	Limit string       `json:"limit,omitempty"`
	// Accounts locked for the time being, quoted for SQL.
	Accounts []string `json:"accounts,omitempty"`
}

func (m *dbManager) markFile() string { return filepath.Join(m.cfg.StateDir(), "db-interrupted.json") }

func (m *dbManager) mark(j *dbJob, limit string, accounts ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, _ := json.Marshal(dbMark{Job: j.DBJob, Limit: limit, Accounts: accounts})
	_ = os.WriteFile(m.markFile(), b, 0o600)
}

func (m *dbManager) unmark() { _ = os.Remove(m.markFile()) }

func (m *dbManager) recoverInterrupted() {
	b, err := os.ReadFile(m.markFile())
	var k dbMark
	if err != nil || json.Unmarshal(b, &k) != nil {
		return
	}
	k.Job.Running, k.Job.Ended = false, time.Now().UTC()
	k.Job.Error = "the agent stopped in the middle; if data is missing, restore the newest safety copy of " + k.Job.Database
	m.jobs = append(m.jobs, &dbJob{DBJob: k.Job, cancel: func() {}})
	undo := myLock(k.Accounts, "UNLOCK")
	if k.Limit != "" {
		undo = pgLimit(k.Job.Database, k.Limit)
	}
	if undo == "" {
		m.unmark()
		return
	}
	go func() {
		for range 60 {
			if e, err := m.engine(k.Job.Engine); err == nil {
				if _, err := e.sql("", undo); err == nil || strings.Contains(err.Error(), "does not exist") {
					m.unmark()
					return
				}
			}
			time.Sleep(10 * time.Second)
		}
	}()
}

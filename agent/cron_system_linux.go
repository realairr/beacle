package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"beacle/shared"
)

type systemCronRow struct {
	line  int
	entry shared.CronEntry
}

type systemCronFile struct {
	path string
	info os.FileInfo
	raw  []byte
	rows []systemCronRow
}

var cronFileName = regexp.MustCompile("^[A-Za-z0-9_-]+$")

// IDs never supply paths. Re-enumerate the fixed locations on every save,
// so a package update, changed user or reordered file invalidates the edit.
func systemCronFiles(etc string) []systemCronFile {
	paths := []string{filepath.Join(etc, "crontab")}
	dir := filepath.Join(etc, "cron.d")
	if d, err := os.Lstat(dir); err == nil && d.IsDir() {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if cronFileName.MatchString(e.Name()) {
				paths = append(paths, filepath.Join(dir, e.Name()))
			}
		}
	}
	var files []systemCronFile
	for _, path := range paths {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		f := systemCronFile{path: path, info: info, raw: raw}
		st := info.Sys().(*syscall.Stat_t)
		writable := st.Uid == uint32(os.Geteuid()) && st.Nlink == 1 && info.Mode().Perm()&0022 == 0
		src := "crontab-system"
		if filepath.Dir(path) == dir {
			src = "cron.d/" + filepath.Base(path)
		}
		rev := sha256.Sum256(raw)
		for n, line := range strings.Split(string(raw), "\n") {
			spec, user, ok := parseCronLine(line, true)
			if !ok {
				continue
			}
			id := fmt.Sprintf("system:%x", sha256.Sum256([]byte(fmt.Sprintf("%s:%x:%d", src, rev, n))))
			f.rows = append(f.rows, systemCronRow{n, shared.CronEntry{
				ID: id, Source: src, User: user, Minute: spec.Minute, Hour: spec.Hour, DayMonth: spec.DayMonth,
				Month: spec.Month, DayWeek: spec.DayWeek, Command: spec.Command,
				Editable: writable && validateCronSpec(spec) == nil,
			}})
		}
		files = append(files, f)
	}
	return files
}

func updateSystemCron(etc, backups, id string, spec shared.CronEntrySpec) error {
	if err := validateCronSpec(spec); err != nil {
		return err
	}
	for _, f := range systemCronFiles(etc) {
		for _, row := range f.rows {
			e := row.entry
			if e.ID != id || !e.Editable {
				continue
			}
			lines := strings.Split(string(f.raw), "\n")
			line := lines[row.line]
			// Retain original spacing and shorthand when only the command changed.
			if e.Minute == spec.Minute && e.Hour == spec.Hour && e.DayMonth == spec.DayMonth && e.Month == spec.Month && e.DayWeek == spec.DayWeek {
				end := strings.TrimRight(line, " \t\r")
				lines[row.line] = strings.TrimSuffix(end, e.Command) + strings.TrimSpace(spec.Command) + line[len(end):]
			} else {
				indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
				spec.Command = e.User + " " + strings.TrimSpace(spec.Command)
				lines[row.line] = indent + renderCronSpec(spec)
				if strings.HasSuffix(line, "\r") {
					lines[row.line] += "\r"
				}
			}
			next := []byte(strings.Join(lines, "\n"))
			if bytes.Equal(next, f.raw) {
				return nil
			}
			return f.replace(backups, next)
		}
	}
	return fmt.Errorf("system cron file changed or is read-only; refresh before editing")
}

func (f systemCronFile) replace(backups string, next []byte) error {
	// Keep backups outside cron.d so the scheduler cannot run them.
	if err := os.MkdirAll(backups, 0700); err != nil {
		return err
	}
	d, err := os.Lstat(backups)
	if err != nil || !d.IsDir() || d.Mode().Perm()&0077 != 0 || d.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("unsafe cron backup directory")
	}
	backup, err := os.CreateTemp(backups, filepath.Base(f.path)+"-*.bak")
	if err != nil {
		return err
	}
	if err = writeCronFile(backup, f.raw); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(f.path), ".beacle-cron-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	st := f.info.Sys().(*syscall.Stat_t)
	if err = tmp.Chown(int(st.Uid), int(st.Gid)); err == nil {
		err = tmp.Chmod(f.info.Mode().Perm())
	}
	if err != nil {
		tmp.Close()
		return err
	}
	if err = writeCronFile(tmp, next); err != nil {
		return err
	}
	info, err := os.Lstat(f.path)
	if err != nil || !os.SameFile(info, f.info) || info.Mode() != f.info.Mode() || info.Sys().(*syscall.Stat_t).Ctim != st.Ctim {
		return fmt.Errorf("cron file changed; refresh and retry")
	}
	current, err := os.ReadFile(f.path)
	if err != nil || !bytes.Equal(current, f.raw) {
		return fmt.Errorf("cron file changed; refresh and retry")
	}
	return os.Rename(tmp.Name(), f.path)
}

func writeCronFile(file *os.File, data []byte) error {
	_, err := file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	return closeErr
}

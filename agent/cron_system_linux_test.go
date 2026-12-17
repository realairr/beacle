package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"beacle/shared"
)

func TestEditSystemCron(t *testing.T) {
	for _, name := range []string{"crontab", "cron.d/e2scrub_all"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, name)
			backups := filepath.Join(root, "backups")
			if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
				t.Fatal(err)
			}
			src := "# keep\nMAILTO=admin\n\n17 * * * * root run-parts /etc/cron.hourly\n@daily   www-data  echo 'a   b'\n@reboot root echo hello\n"
			if err := os.WriteFile(path, []byte(src), 0640); err != nil {
				t.Fatal(err)
			}
			rows := systemCronFiles(root)[0].rows
			if len(rows) != 3 || !rows[0].entry.Editable || rows[2].entry.Editable || rows[1].entry.Command != "echo 'a   b'" {
				t.Fatal(rows)
			}
			spec := shared.CronEntrySpec{Minute: "25", Hour: "*", DayMonth: "*", Month: "*", DayWeek: "*", Command: "echo done"}
			update := func(id string) error { return updateSystemCron(root, backups, id, spec) }
			if err := update(rows[0].entry.ID); err != nil {
				t.Fatal(err)
			}
			if update(rows[1].entry.ID) == nil {
				t.Fatal("accepted stale edit")
			}
			want := strings.Replace(src, "17 * * * * root run-parts /etc/cron.hourly", "25 * * * * root echo done", 1)
			got, _ := os.ReadFile(path)
			if string(got) != want {
				t.Fatal(string(got))
			}
			info, _ := os.Stat(path)
			if info.Mode().Perm() != 0640 {
				t.Fatal(info.Mode())
			}
			files, _ := os.ReadDir(backups)
			if len(files) != 1 {
				t.Fatal(files)
			}
			bak, _ := os.ReadFile(filepath.Join(backups, files[0].Name()))
			if string(bak) != src {
				t.Fatal("backup mismatch")
			}
			spec.Minute = "0"
			spec.Hour = "0"
			if err := update(systemCronFiles(root)[0].rows[1].entry.ID); err != nil {
				t.Fatal(err)
			}
			got, _ = os.ReadFile(path)
			if !strings.Contains(string(got), "@daily   www-data  echo done\n") {
				t.Fatal(string(got))
			}
		})
	}
}

func TestSystemCronRejectsUnsafeEdits(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "crontab")
	src := "5 6 * * * root echo ok\n"
	if err := os.WriteFile(path, []byte(src), 0600); err != nil {
		t.Fatal(err)
	}
	id := systemCronFiles(dir)[0].rows[0].entry.ID
	spec := shared.CronEntrySpec{Minute: "0", Hour: "0", DayMonth: "*", Month: "*", DayWeek: "*", Command: "echo x"}
	if updateSystemCron(dir, path, id, spec) == nil {
		t.Fatal("saved without backup")
	}
	for _, bad := range []string{"50-2", "/2", "1, 2", "1,\n2", "99"} {
		spec.Minute = bad
		if updateSystemCron(dir, filepath.Join(dir, "backup"), id, spec) == nil {
			t.Fatal(bad)
		}
	}
	spec.Minute = "1"
	spec.Command = "echo x\n* * * * * root echo y"
	if updateSystemCron(dir, filepath.Join(dir, "backup"), id, spec) == nil {
		t.Fatal("multiline")
	}
	if b, _ := os.ReadFile(path); string(b) != src {
		t.Fatal(string(b))
	}
	if err := os.Rename(path, path+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path+".real", path); err != nil {
		t.Fatal(err)
	}
	if len(systemCronFiles(dir)) != 0 {
		t.Fatal("followed symlink")
	}
}

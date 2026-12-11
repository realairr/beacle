//go:build linux

package main

import (
	"os"
	"testing"
)

// Fixtures shaped like Alpine 3.21 output (frog): services repeat across
// runlevels in rc-status -a, and a started sighting must win.
func TestParseRcStatus(t *testing.T) {
	out := `
Runlevel: default
 crond                                                             [  started  ]
 beacle-agent                                          [  started 00:02:42 (0) ]
 networking                                                        [  started  ]
Runlevel: boot
 bootmisc                                                          [  started  ]
 networking                                                        [  started  ]
 savecache                                                         [  stopped  ]
 crond                                                             [  stopped  ]
`
	got := parseRcStatus(out)
	want := map[string]string{
		"crond":        "started", // started in default beats stopped later
		"beacle-agent": "started",
		"networking":   "started",
		"bootmisc":     "started",
		"savecache":    "stopped",
	}
	if len(got) != len(want) {
		t.Fatalf("parseRcStatus = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("status[%q] = %q, want %q", k, got[k], v)
		}
	}
}

func TestParseRcUpdateShow(t *testing.T) {
	out := "         beacle-agent | default\n                crond | default\n           networking | default boot\n"
	got := parseRcUpdateShow(out)
	for _, name := range []string{"beacle-agent", "crond", "networking"} {
		if !got[name] {
			t.Errorf("enabled[%q] = false, want true (all: %v)", name, got)
		}
	}
	if got["sshd"] {
		t.Error("sshd must not be enabled")
	}
}

func TestOpenrcDescription(t *testing.T) {
	path := t.TempDir() + "/svc"
	if err := os.WriteFile(path, []byte("#!/sbin/openrc-run\ndescription=\"Beacle VPS Agent\"\ncommand=\"x\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := openrcDescription(path); got != "Beacle VPS Agent" {
		t.Errorf("description = %q, want %q", got, "Beacle VPS Agent")
	}
	if got := openrcDescription(path + ".missing"); got != "" {
		t.Errorf("missing file description = %q, want empty", got)
	}
}

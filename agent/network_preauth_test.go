//go:build linux

package main

import "testing"

func TestPreAuthSSHDoesNotProtectItsAddress(t *testing.T) {
	titles := map[string]string{
		"1": "sshd-session: root [priv]\x00", "2": "sshd-auth: a@pts/0 [net]\x00",
		"3": "sshd-session: ubuntu [priv]\x00", "4": "sshd-session: ubuntu@pts/0\x00",
	}
	old := procTitle
	procTitle = func(pid string) string { return titles[pid] }
	defer func() { procTitle = old }()
	if !sshPreAuth(`users:(("sshd-auth",pid=2,fd=4),("sshd-session",pid=1,fd=4))`) {
		t.Fatal("a connection before sign-in counted as signed in")
	}
	if sshPreAuth(`users:(("sshd-session",pid=4,fd=4),("sshd-session",pid=3,fd=4))`) {
		t.Fatal("a signed-in connection counted as a stranger's")
	}
}

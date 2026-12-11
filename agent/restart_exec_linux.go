//go:build linux

package main

import (
	"os"
	"os/exec"
	"syscall"
)

// reexec replaces this process with the (just swapped-in) binary at bin,
// keeping the same PID. Used when no init system is driving restarts
// (systemctl/rc-service absent): the supervisor-less manual run still
// picks up the new binary, and under a supervisor the PID never changes.
func reexec(bin string) error {
	return syscall.Exec(bin, os.Args, os.Environ())
}

// startDetached launches cmd in its own session, so it survives this
// process (and its process group) being stopped — needed when the thing
// being launched is the service manager restarting this very service:
// rc-service run as a plain child gets killed with the service before
// its start phase ever runs (verified on Alpine).
func startDetached(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return cmd.Start()
}

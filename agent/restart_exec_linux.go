//go:build linux

package main

import (
	"os"
	"syscall"
)

// reexec replaces this process with the (just swapped-in) binary at bin,
// keeping the same PID. Used when no init system is driving restarts
// (systemctl/rc-service absent): the supervisor-less manual run still
// picks up the new binary, and under a supervisor the PID never changes.
func reexec(bin string) error {
	return syscall.Exec(bin, os.Args, os.Environ())
}

//go:build !linux

package main

import "errors"

// reexec is Linux-only (syscall.Exec); elsewhere the caller falls through
// to a plain exit and lets the OS service manager bring the agent back.
func reexec(string) error {
	return errors.New("reexec unsupported on this OS")
}

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// errAlreadyRunning marks "another backend owns this data directory". The
// panel spawns and adopts backends by itself, so the reachable duplicate is
// a second panel (before this lock existed), the dev script, or a hand-run
// binary — each of which used to get as far as starting plugins and the
// WireGuard service before dying on the occupied panel port, with both
// processes writing the same store in between.
var errAlreadyRunning = errors.New("another beacle-backend is already running for this data directory")

// instanceLock is an OS-held exclusive lock on <dataDir>/backend.lock. It is
// released by the kernel when the process dies however it dies, so a crash
// never leaves a stale lock behind — unlike a pid file, which would.
type instanceLock struct {
	f *os.File
}

// acquireInstanceLock takes the lock for dataDir, or reports
// errAlreadyRunning. The lock is per data directory, deliberately: two
// backends serving different data are a deployment choice, two backends
// sharing one store is corruption.
func acquireInstanceLock(dataDir string) (*instanceLock, error) {
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(abs, 0o755); err != nil {
		return nil, err
	}
	path := filepath.Join(abs, "backend.lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockFile(f); err != nil {
		f.Close()
		return nil, fmt.Errorf("%w (%s): %v", errAlreadyRunning, path, err)
	}
	// Best-effort diagnostics for whoever finds the lock held: which pid,
	// since when. The lock itself, not this text, is the guard.
	_, _ = f.Seek(0, 0)
	_ = f.Truncate(0)
	_, _ = fmt.Fprintf(f, "pid %d\nstarted %s\n", os.Getpid(), time.Now().Format(time.RFC3339))
	_ = f.Sync()
	return &instanceLock{f: f}, nil
}

func (l *instanceLock) release() {
	if l == nil || l.f == nil {
		return
	}
	unlockFile(l.f)
	l.f.Close()
	l.f = nil
}

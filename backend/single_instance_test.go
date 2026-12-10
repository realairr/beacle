package main

import (
	"errors"
	"testing"
)

func TestInstanceLockExcludesSecondBackend(t *testing.T) {
	dir := t.TempDir()

	first, err := acquireInstanceLock(dir)
	if err != nil {
		t.Fatalf("first acquire: %v", err)
	}

	second, err := acquireInstanceLock(dir)
	if second != nil {
		second.release()
		t.Fatal("second acquire succeeded while the first backend holds the lock")
	}
	if !errors.Is(err, errAlreadyRunning) {
		t.Fatalf("second acquire error = %v, want errAlreadyRunning", err)
	}

	// A different data directory is a different backend — allowed.
	other, err := acquireInstanceLock(t.TempDir())
	if err != nil {
		t.Fatalf("acquire for another data dir: %v", err)
	}
	other.release()

	first.release()
	third, err := acquireInstanceLock(dir)
	if err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	third.release()
}

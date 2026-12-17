//go:build !linux

package main

import "os"

func copyProxyOwner(f *os.File, info os.FileInfo) error { return nil }

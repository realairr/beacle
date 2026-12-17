package main

import (
	"os"
	"syscall"
)

func copyProxyOwner(f *os.File, info os.FileInfo) error {
	st := info.Sys().(*syscall.Stat_t)
	return f.Chown(int(st.Uid), int(st.Gid))
}

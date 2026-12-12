//go:build linux || darwin || freebsd || dragonfly

package main

import "syscall"

// freeBytes returns a reader of the space an unprivileged process may still write on dir's
// file system.
func freeBytes(dir string) func() (int64, error) {
	return func() (int64, error) {
		var st syscall.Statfs_t
		if err := syscall.Statfs(dir, &st); err != nil {
			return 0, err
		}
		return int64(st.Bavail) * int64(st.Bsize), nil
	}
}

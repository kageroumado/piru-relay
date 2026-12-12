//go:build !(linux || darwin || freebsd || dragonfly)

package main

// freeBytes returns nil where this build has no reader of free disk space: the relay then skips
// the -min-free check and -store-budget alone bounds the database.
func freeBytes(string) func() (int64, error) { return nil }

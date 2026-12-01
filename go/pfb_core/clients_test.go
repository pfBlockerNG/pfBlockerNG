package main

import (
	"os"
	"path/filepath"
	"testing"
)

// Only the privileged process calls Core since pfB-DNS runs inside it (#4303): a directory an earlier Core opened to pfB-DNS's
// group is closed again.

func TestWithoutASocketGroupAnOpenedDirectoryIsClosedAgain(t *testing.T) {
	// Given a directory an earlier start with --socket-group left at 0750
	dir, err := os.MkdirTemp("", "pfbcore")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	run := filepath.Join(dir, "run")
	if err := os.Mkdir(run, 0o750); err != nil {
		t.Fatal(err)
	}
	// When Core starts without one, the directory is root's alone again
	start(t, func(o *options) { o.socket = filepath.Join(run, "api.sock") }, nil)
	info, err := os.Lstat(run)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Errorf("directory mode = %v, want 0700", info.Mode().Perm())
	}
}

// Package hookstest runs a test of Starlark hooks without root: no .star hook runs as root, and CI's containers do.
package hookstest

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

// Nobody is the user and group id AsUser's test runs with.
const Nobody = 65534

// AsUser, called first in a top-level test, returns false without root, and the test goes on. As root it runs that test alone
// in a copy of the test binary that is Nobody's, fails t as it fails, and returns true: the caller returns.
func AsUser(t *testing.T) bool {
	t.Helper()
	if os.Geteuid() != 0 {
		return false
	}
	dir := Open(t)
	binary := filepath.Join(dir, "test")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cp", self, binary).CombinedOutput(); err != nil {
		t.Fatalf("copying the test binary: %v: %s", err, out)
	}
	if err := os.Chmod(binary, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(binary, "-test.run=^"+t.Name()+"$", "-test.v")
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: Nobody, Gid: Nobody, Groups: []uint32{Nobody}}}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("as uid %d: %v\n%s", Nobody, err, out)
	}
	return true
}

// Open is a temporary folder every user may enter; t.TempDir's parent is its maker's alone.
func Open(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "pfb-hookstest-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

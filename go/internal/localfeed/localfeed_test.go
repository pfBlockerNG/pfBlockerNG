package localfeed

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func writeFeed(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The reader opens the file it checked (#4783 review): a leaf swapped between the check and the open, here for a symlink to a
// file outside the folders, is refused rather than read.
func TestTheLocalFeedReaderRefusesALeafSwappedAfterItsCheck(t *testing.T) {
	allowed, other := t.TempDir(), t.TempDir()
	feed := filepath.Join(allowed, "list.txt")
	writeFeed(t, feed, "192.0.2.1\n")
	writeFeed(t, filepath.Join(other, "outside.txt"), "outside\n")
	checkLeaf = func(p string) (os.FileInfo, error) {
		info, err := os.Lstat(p)
		if err := os.Remove(p); err != nil {
			t.Error(err)
		}
		if err := os.Symlink(filepath.Join(other, "outside.txt"), p); err != nil {
			t.Error(err)
		}
		return info, err
	}
	t.Cleanup(func() { checkLeaf = os.Lstat })
	if f, err := Open("file://"+feed, []string{allowed}); err == nil {
		_ = f.Close()
		t.Error("the swapped leaf was opened, want it refused")
	}
}

// A leaf swapped for a FIFO between the check and the open is refused at once rather than waited on (#4783 review round 3).
func TestTheLocalFeedReaderRefusesAFIFOSwappedInAfterItsCheck(t *testing.T) {
	allowed := t.TempDir()
	feed := filepath.Join(allowed, "list.txt")
	writeFeed(t, feed, "192.0.2.1\n")
	checkLeaf = func(p string) (os.FileInfo, error) {
		info, err := os.Lstat(p)
		if err := os.Remove(p); err != nil {
			t.Error(err)
		}
		if err := syscall.Mkfifo(p, 0o644); err != nil {
			t.Error(err)
		}
		return info, err
	}
	t.Cleanup(func() { checkLeaf = os.Lstat })
	done := make(chan error, 1)
	go func() {
		f, err := Open("file://"+feed, []string{allowed})
		if err == nil {
			_ = f.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("the swapped leaf was opened, want it refused")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("STUCK: the reader waits on a FIFO swapped in after its check")
	}
}

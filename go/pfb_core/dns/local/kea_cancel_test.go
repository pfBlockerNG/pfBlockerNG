package local

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"
)

// Scenario (#4439 review): a Kea that takes the command and never answers holds a lease read only until its context ends,
// not until its deadline: pfB-DNS's stop waits for the read.
func TestALeaseReadEndsWithItsContext(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "kea4.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	read := make(chan struct{})
	go func() { // accepts, reads the command, never answers
		if c, err := l.Accept(); err == nil {
			t.Cleanup(func() { _ = c.Close() })
			_, _ = c.Read(make([]byte, 64))
			close(read)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := keaCommand(ctx, sock, "lease4-get-all"); done <- err }()
	select {
	case <-read: // the exchange is under way: the cancel now has a connection to end
	case <-time.After(10 * time.Second):
		t.Fatal("STUCK: Kea's stand-in read no command within 10 s")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("lease read = %v; want %v", err, context.Canceled)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("STUCK: the lease read outlived its cancelled context by 10 s")
	}
}

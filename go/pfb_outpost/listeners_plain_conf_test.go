package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Scenario (#6167): the Outpost asks whether pfSense moved Unbound aside by reading its config, before it serves anything.
//
// Given a pipe where the config should be, when the Outpost starts to follow it, or it takes the config's place later, then the
// Outpost does not wait for it and takes Unbound as not moved; and given the config behind a link, it is still read.
func TestAConfigThatIsAPipeDoesNotHoldTheListenersUp(t *testing.T) {
	dir := t.TempDir()
	pipe, conf, link := filepath.Join(dir, "pipe"), filepath.Join(dir, "unbound.conf"), filepath.Join(dir, "link")
	if err := syscall.Mkfifo(pipe, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(conf, []byte("server:"+takeoverLine+"}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(conf, link); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		path string
		want bool
	}{{conf, true}, {link, true}, {pipe, false}} {
		l := newListeners(dir, dir, "", t.Logf)
		done := make(chan struct{})
		go func() { defer close(done); l.follow(c.path) }()
		select {
		case <-done:
			if l.tookOver != c.want {
				t.Errorf("%s: moved aside = %v, want %v", filepath.Base(c.path), l.tookOver, c.want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("STUCK: the Outpost waits for %s", filepath.Base(c.path))
		}
	}
}

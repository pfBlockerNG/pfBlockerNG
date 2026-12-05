package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// Scenario: pfSense regenerates Unbound just as the Outpost takes Unbound over, so the Resolver hook holds the record's lock file
// shared for an instant. The Outpost still ends up holding the lock: the takeover is live for the regenerations that follow.
func TestTheTakeoverLockIsTakenWhileAHookIsCheckingIt(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freePort(t)}
	l := newTestListeners(t, p)
	l.hook = filepath.Join(t.TempDir(), "pfb_core_include.inc")
	hookPlatform(t, l)
	hook, err := os.OpenFile(l.taken+".lock", os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	fd := int(hook.Fd())
	if err := syscall.Flock(fd, syscall.LOCK_SH); err != nil {
		t.Fatal(err)
	}
	released := make(chan struct{})
	go func() {
		time.Sleep(200 * time.Millisecond)
		_ = syscall.Flock(fd, syscall.LOCK_UN)
		close(released)
	}()
	defer func() { <-released; _ = hook.Close() }()

	askHeld(t, l, link.ListenersUp)

	if !locked(t, l.taken+".lock") {
		t.Errorf("the Outpost does not hold the takeover lock after a hook checked it: regenerations would give Unbound the port back")
	}
}

package main

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// crashingCore writes a Core program that records each start in dir/starts and exits 3, except its start number hold, which
// runs until TERM (0: none does).
func crashingCore(t *testing.T, dir string, hold int) string {
	t.Helper()
	path := filepath.Join(dir, "core.sh")
	script := "#!/bin/sh\necho start >> " + filepath.Join(dir, "starts") + "\n" +
		"[ \"$(wc -l < " + filepath.Join(dir, "starts") + ")\" -eq " + strconv.Itoa(hold) + " ] && exec sleep 600\nexit 3\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func starts(dir string) int {
	b, _ := os.ReadFile(filepath.Join(dir, "starts"))
	return strings.Count(string(b), "start\n")
}

func (p *fakePlatform) noticesFiled() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.notices)
}

// runSupervisor runs s until the returned stop, which waits for it; a test that fails before its stop still stops it.
func runSupervisor(t *testing.T, s *supervisor) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.run(ctx); close(done) }()
	stop = func() {
		cancel()
		select {
		case <-done:
		case <-time.After(watchdog):
			t.Error("STUCK: the supervisor did not stop")
		}
	}
	t.Cleanup(stop)
	return stop
}

func shortRestarts(t *testing.T) {
	t.Helper()
	was := restartDelay
	restartDelay = time.Millisecond
	t.Cleanup(func() { restartDelay = was })
}

// Scenario (#4451): every Core exit gives Unbound back, but Unbound fails to start each time. Once safe mode starts no Core
// exits any more, and the Outpost keeps trying until Unbound holds its port.
func TestSafeModeKeepsGivingUnboundBackUntilItStarts(t *testing.T) {
	shortRestarts(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "unbound.taken"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	p := &fakePlatform{mode: "standalone", port: freePort(t), noStart: 6}
	l := newListeners(dir, dir, "", t.Logf)
	l.settings = p.settings(t)
	t.Cleanup(l.stop)

	stop := runSupervisor(t, &supervisor{core: crashingCore(t, dir, 0), pidfile: filepath.Join(dir, "core.pid"), logf: t.Logf, listeners: l})
	defer stop()
	// five failed starts, one per exit, then safe mode's: the record goes once one succeeds
	waitFor(t, func() bool { _, err := os.Stat(filepath.Join(dir, "unbound.taken")); return os.IsNotExist(err) })
	if n := len(p.unboundCalls()); n != 7 {
		t.Errorf("%d Unbound starts, want 7: one per exit, then retries in safe mode until one succeeds", n)
	}
	if n := starts(dir); n != 5 {
		t.Errorf("Core started %d times, want 5: the retries that gave Unbound back are safe mode's, with no Core started", n)
	}
}

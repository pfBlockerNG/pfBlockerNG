package scheduler

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/schedule"
)

// WHEN two recoveries of one finished receipt overlap (a poll records it while the Update's own done callback, a Start or a
// tick recovers too) THEN the later one waits for the first and finds the receipt recorded: neither reports a result still
// waiting to be recorded, which a Start answers as unavailable and Done logs as a result not recorded (issue #4519).
func TestOverlappingRecoveriesOfOneReceiptBothSucceed(t *testing.T) {
	f := newFixture(t, allEntries(), stateText(map[string]string{feedA: pending(occ10)}))
	logPath := filepath.Join(t.TempDir(), "update.log")
	f.s.cfg.LogPath = logPath
	writeReceipt(t, logPath, receipt(occ10))

	// The first recovery takes the lifetime lock and stays in its record step, which waits for s.mu, until the second has
	// either returned or is blocked waiting for its turn. Both are read from the goroutines' stacks, never from elapsed time.
	results := make(chan error, 2)
	f.s.mu.Lock()
	released := false
	release := func() {
		if !released {
			released = true
			f.s.mu.Unlock()
		}
	}
	defer release()
	go func() { results <- f.s.Recover() }()
	awaitStack(t, results, release, "the first recovery to reach its record step", func(g string) bool {
		return strings.Contains(g, "(*Scheduler).reconcile")
	})
	go func() { results <- f.s.Recover() }()
	awaitStack(t, results, release, "the second recovery to wait for its turn", func(g string) bool {
		return strings.Contains(g, "(*Scheduler).Recover(") && !strings.Contains(g, "(*Scheduler).reconcile") &&
			strings.Contains(g, "sync.(*Mutex).Lock")
	})
	release()
	for range 2 {
		if err := <-results; err != nil {
			t.Errorf("an overlapping recovery = %v, want nil", err)
		}
	}
	finished, completed := int64(50), occ10
	wantItem(t, f.items(), feedA, schedule.Item{LastSuccessfulCheck: &finished, LastCompletedOccurrence: &completed, CompletionOutcome: schedule.Success})
}

// awaitStack returns once some goroutine's stack satisfies match. A recovery that returns first fails the test: while the
// test holds s.mu, no recovery may return. The deadline only salvages a stuck run.
func awaitStack(t *testing.T, results <-chan error, release func(), what string, match func(goroutine string) bool) {
	t.Helper()
	buf := make([]byte, 1<<20)
	for deadline := time.Now().Add(30 * time.Second); ; {
		select {
		case err := <-results:
			release() // the buffered channel takes the other recovery's result once it finishes
			t.Fatalf("waiting for %s, a recovery returned %v while the other held the receipt; want it to wait and find the receipt recorded", what, err)
		default:
		}
		for _, g := range strings.Split(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
			if match(g) {
				return
			}
		}
		if time.Now().After(deadline) {
			release()
			t.Fatalf("STUCK/ENVIRONMENT: never saw %s", what)
		}
		runtime.Gosched()
	}
}

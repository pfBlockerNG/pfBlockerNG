package scheduler

import (
	"os"
	"path/filepath"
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

	f.s.mu.Lock() // a recovery that takes the lifetime lock first stays in its record step until both have started
	results := make(chan error, 2)
	go func() { results <- f.s.Recover() }()
	deadline := time.Now().Add(5 * time.Second)
	for { // the first recovery has made the lifetime lock file, then takes the lock at once
		if _, err := os.Stat(logPath + ".lock"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			f.s.mu.Unlock()
			t.Fatal("the first recovery never took the lifetime lock")
		}
		time.Sleep(time.Millisecond)
	}
	go func() { results <- f.s.Recover() }()
	select {
	case err := <-results:
		f.s.mu.Unlock()
		t.Fatalf("a recovery returned %v while the other held the receipt; want it to wait and find the receipt recorded", err)
	case <-time.After(time.Second):
	}
	f.s.mu.Unlock()
	for range 2 {
		if err := <-results; err != nil {
			t.Errorf("an overlapping recovery = %v, want nil", err)
		}
	}
	finished, completed := int64(50), occ10
	wantItem(t, f.items(), feedA, schedule.Item{LastSuccessfulCheck: &finished, LastCompletedOccurrence: &completed, CompletionOutcome: schedule.Success})
}

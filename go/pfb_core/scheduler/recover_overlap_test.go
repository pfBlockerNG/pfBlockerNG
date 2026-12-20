package scheduler

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/schedule"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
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

// WHEN a recovery (a tick's, a Start's) has recorded the result of an Update and runs what follows it (Recorded) THEN another one, or
// the Update's own done callback, which the gate reports the Update's end after, returns only once that is over (issue #4850).
func TestARecoveryThatOverlapsTheRecordedStepsWaitsForThem(t *testing.T) {
	for name, overlap := range map[string]func(*Scheduler) error{
		"Recover": (*Scheduler).Recover,
		"Done": func(s *Scheduler) error {
			s.Done(update.Request{Trigger: "scheduled"}, update.Result{}, nil)
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, allEntries(), stateText(map[string]string{feedA: pending(occ10)}))
			f.s.cfg.LogPath = filepath.Join(t.TempDir(), "update.log")
			writeReceipt(t, f.s.cfg.LogPath, receipt(occ10))
			reached, proceed := make(chan struct{}), make(chan struct{})
			release := sync.OnceFunc(func() { close(proceed) })
			defer release()
			runs := 0
			f.s.cfg.Recorded = func() { runs++; close(reached); <-proceed }

			results := make(chan error, 2)
			go func() { results <- f.s.Recover() }()
			<-reached
			go func() { results <- overlap(f.s) }()
			awaitStack(t, results, release, "the overlapping "+name+" to wait for its turn", func(g string) bool {
				return strings.Contains(g, "(*Scheduler).Recover(") && strings.Contains(g, "sync.(*Mutex).Lock")
			})
			release()
			for range 2 {
				if err := <-results; err != nil {
					t.Errorf("an overlapping recovery = %v, want nil", err)
				}
			}
			if runs != 1 {
				t.Errorf("Recorded ran %d times, want once", runs)
			}
		})
	}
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

// WHEN a recovery ends, whether it recorded the receipt, found it recorded or failed to record it THEN Released runs once, with
// the lifetime lock given back: a writer the gate refused during the recovery is admitted on the try Released wakes (issue #4993).
func TestARecoveryReportsTheLockReleasedOnceItIsFree(t *testing.T) {
	for _, name := range []string{"recorded now", "recorded before", "not recorded"} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, allEntries(), stateText(map[string]string{feedA: pending(occ10)}))
			f.s.cfg.LogPath = filepath.Join(t.TempDir(), "update.log")
			writeReceipt(t, f.s.cfg.LogPath, receipt(occ10))
			switch name {
			case "recorded before":
				if err := f.s.Recover(); err != nil {
					t.Fatal(err)
				}
			case "not recorded":
				f.s.cfg.StatePath = filepath.Join(t.TempDir(), "missing", "state.json")
			}
			runs := 0
			f.s.cfg.Released = func() {
				runs++
				if state, err := os.ReadFile(f.s.cfg.LogPath + ".status"); err != nil || strings.Contains(string(state), `"settled":true`) == (name == "not recorded") {
					t.Errorf("the receipt as Released runs = %s, %v; want the recovery over", state, err)
				}
				lock, err := (&update.Command{}).Admit(f.s.cfg.LogPath)
				if err != nil {
					t.Errorf("the admission as Released runs = %v, want it free", err)
					return
				}
				lock.Close()
			}
			if err := f.s.Recover(); (err != nil) != (name == "not recorded") {
				t.Fatalf("Recover = %v", err)
			}
			if runs != 1 {
				t.Errorf("Released ran %d times, want once", runs)
			}
		})
	}
}

// WHEN a Start recovers before it asks the gate THEN Released runs after its last try, so the writer it wakes cannot take the gate
// from that Start; a Start the gate refuses with ErrRunning leaves the wake to whoever has the gate (issue #4993).
func TestAStartReportsItsRecoveriesReleasedOnlyAfterItsLastTry(t *testing.T) {
	for _, tc := range []struct {
		name    string
		answers []error // the gate's, one for each try
		want    int
	}{
		{"started", []error{nil}, 1},
		{"recovers again", []error{update.ErrRecoveryRequired, nil}, 1},
		{"stopped", []error{update.ErrStopped}, 1},
		{"running", []error{update.ErrRunning}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, allEntries(), stateText(map[string]string{feedA: pending(occ10)}))
			f.s.cfg.LogPath = filepath.Join(t.TempDir(), "update.log")
			writeReceipt(t, f.s.cfg.LogPath, receipt(occ10))
			runs, tries := 0, 0
			f.s.cfg.Released = func() { runs++ }
			f.s.Bind(func(update.Request, func() (map[string]int64, error)) error {
				if runs != 0 {
					t.Errorf("Released ran %d times before try %d asked the gate, want none", runs, tries+1)
				}
				tries++
				return tc.answers[tries-1]
			})
			if err := f.s.Start("apply", "", ""); !errors.Is(err, tc.answers[len(tc.answers)-1]) {
				t.Fatalf("Start = %v, want %v", err, tc.answers[len(tc.answers)-1])
			}
			if tries != len(tc.answers) || runs != tc.want {
				t.Errorf("the gate was asked %d times and Released ran %d times, want %d and %d", tries, runs, len(tc.answers), tc.want)
			}
		})
	}
}

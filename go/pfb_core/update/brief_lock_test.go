package update

import (
	"context"
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

// leaveReceipt leaves the receipt of an Update that ended, recorded in the schedule (settled) or not yet, and takes the
// lifetime lock as another process or a recovery does. "none" leaves no receipt, as before the first Update.
func leaveReceipt(t *testing.T, receipt string) (logPath string, held *os.File) {
	t.Helper()
	logPath = independentLog(t).Name()
	if receipt != "none" {
		finished, exitCode := int64(200), 0
		if err := writeWorkerState(logPath+".status", workerState{
			Version: workerVersion, Nonce: strings.Repeat("a", 64), Path: "/bin/true", Request: Request{Trigger: "manual"},
			StartedAt: 100, FinishedAt: &finished, ExitCode: &exitCode, Settled: receipt == "recorded",
		}); err != nil {
			t.Fatal(err)
		}
	}
	held, err := operationLock(logPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { held.Close() })
	return logPath, held
}

func setBriefHold(t *testing.T, d time.Duration) {
	t.Helper()
	old := briefHold
	briefHold = d
	t.Cleanup(func() { briefHold = old })
}

// afterItWaits releases held once call, which runs fn, sleeps between two tries for the lock, and returns fn's error. It reads the
// goroutines' stacks, never the elapsed time: the deadline only salvages a stuck run. A call that does not wait fails the test.
func afterItWaits(t *testing.T, held *os.File, call string, fn func() error) error {
	t.Helper()
	result := make(chan error, 1)
	go func() { result <- fn() }()
	buf := make([]byte, 1<<20)
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); runtime.Gosched() {
		select {
		case err := <-result:
			t.Fatalf("%s while the lock is held briefly returned %v at once; want it to wait for the lock", call, err)
		default:
		}
		for _, g := range strings.Split(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
			if strings.Contains(g, call+"(") && strings.Contains(g, "time.Sleep(") {
				held.Close()
				return recv(t, result, call+" never returned after the lock was free")
			}
		}
	}
	t.Fatalf("STUCK/ENVIRONMENT: never saw %s wait", call)
	return nil
}

// issue #4395: a poll or a recovery holds the lifetime lock for a moment while no Update runs. A temporary unlock (Hold) and an
// Update asked for in that moment go on once the lock is free, and are not told that a result waits to be recorded.
func TestAHoldAndAStartWaitForABriefHolderOfTheLock(t *testing.T) {
	for _, receipt := range []string{"recorded", "none"} {
		for _, call := range []string{"Hold", "Start"} {
			t.Run(call+", receipt "+receipt, func(t *testing.T) {
				setBriefHold(t, time.Minute)
				logPath, held := leaveReceipt(t, receipt)
				ran := make(chan struct{}, 1)
				note := func() error { ran <- struct{}{}; return nil }
				g := New(logPath, nil, nil)
				g.Admit = (&Command{Path: "/bin/true"}).Admit
				g.run = func(ctx context.Context, _ Request, _ *os.File) (Result, error) { return Result{}, note() }
				t.Cleanup(g.Stop)
				err := afterItWaits(t, held, "(*Command).Admit", func() error {
					if call == "Hold" {
						return g.Hold(note)
					}
					return g.Start(Request{Trigger: "manual"}, nil)
				})
				if err != nil {
					t.Fatalf("%s once the brief holder is gone = %v, want nil", call, err)
				}
				recv(t, ran, call+" ran nothing")
			})
		}
	}
}

// issue #4395: a poll that reads the receipt as the Update's own completion records it, or a worker that is about to exit, does not
// keep the result out of the schedule.
func TestARecoveryWaitsForABriefHolderOfTheLock(t *testing.T) {
	setBriefHold(t, time.Minute)
	logPath, held := leaveReceipt(t, "unrecorded")
	recorded := 0
	err := afterItWaits(t, held, "update.Recover", func() error {
		return Recover(logPath, func(int64, map[string]int64, Result, error) error { recorded++; return nil })
	})
	if state, readErr := readWorkerState(logPath + ".status"); err != nil || recorded != 1 || readErr != nil || !state.Settled {
		t.Errorf("Recover once the brief holder is gone = %v, recorded %d times, receipt %+v (%v); want it recorded once", err, recorded, state, readErr)
	}
}

// issue #4395: before the first Update there is no receipt. A poll in the moment a recovery holds the lock is answered that no Update
// ran, once the lock is free, and does not fail: the Update page would stop polling.
func TestAViewBeforeTheFirstUpdateWaitsForABriefHolderOfTheLock(t *testing.T) {
	setBriefHold(t, time.Minute)
	logPath, held := leaveReceipt(t, "none")
	g := New(logPath, nil, nil)
	g.Admit = (&Command{Path: "/bin/true"}).Admit
	t.Cleanup(g.Stop)
	var view View
	err := afterItWaits(t, held, "(*Gate).View", func() (err error) { view, err = g.View(0, 0); return err })
	if err != nil || view.Running || view.Update != nil {
		t.Errorf("View once the brief holder is gone = %+v, %v; want no Update and no error", view, err)
	}
}

// issue #4395: a holder that stays is reported as an Update that runs, unless a result does wait to be recorded.
func TestAnAdmissionNamesWhyTheLockStaysHeld(t *testing.T) {
	for receipt, want := range map[string]error{"recorded": ErrRunning, "none": ErrRunning, "unrecorded": ErrRecoveryRequired} {
		t.Run(receipt, func(t *testing.T) {
			setBriefHold(t, 0)
			if receipt == "unrecorded" {
				setBriefHold(t, time.Hour) // this answer never waits: the recovery may need a lock that the caller holds
			}
			logPath, _ := leaveReceipt(t, receipt)
			if a, err := (&Command{Path: "/bin/true"}).Admit(logPath); !errors.Is(err, want) {
				a.Close()
				t.Errorf("Admit with the receipt %s and the lock held = %v, want %v", receipt, err, want)
			}
		})
	}
}

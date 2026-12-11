package scheduler

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/schedule"
)

// Issue #4563 (owner, 2026-12-11): while pfBlockerNG's master switch is off, the quarter hour starts nothing but the apply of a
// change that waits for one, which takes the package down when the save that turned it off could not.

// offFixture is a fixture whose feedA is due, with the master switch and the pending apply the settings read reports.
func offFixture(t *testing.T, off, pending bool) *fixture {
	t.Helper()
	f := newFixture(t, allEntries(), stateText(map[string]string{dcc: completed(occ03), bl: completed(occ03)}))
	cfg := f.config()
	cfg.Off = func() (bool, bool) { return off, pending }
	f.s = New(cfg)
	f.s.Bind(f.start)
	return f
}

// Scenario: a feed is due while the package is off and no change waits.
//
// GIVEN the master switch is off and no change waits for an apply
// WHEN the quarter hour ticks with feedA due
// THEN no Update is requested and feedA's occurrence is not reserved.
func TestTickStartsNothingWhileThePackageIsOff(t *testing.T) {
	f := offFixture(t, true, false)

	f.tick()

	if reqs := f.requests(); len(reqs) != 0 {
		t.Errorf("the package is off, yet %+v was requested", reqs)
	}
	if it := f.items()[feedA]; it.PendingOccurrence != nil {
		t.Errorf("%s = %+v, want no reserved occurrence while the package is off", feedA, it)
	}
}

// Scenario: the save that turned the package off left its apply pending (an Update ran, so it got a conflict).
//
// GIVEN the master switch is off and a change waits for an apply
// WHEN the quarter hour ticks with feedA due
// THEN one apply Update is requested, with no feed, and feedA's occurrence is not reserved.
func TestTickStartsTheApplyOfAPendingChangeWhileThePackageIsOff(t *testing.T) {
	f := offFixture(t, true, true)

	f.tick()

	if reqs := f.requests(); len(reqs) != 1 {
		t.Fatalf("%d Updates requested, want the one apply: %+v", len(reqs), reqs)
	}
	wantRequest(t, f.last(), "apply", nil, nil)
	if it := f.items()[feedA]; it.PendingOccurrence != nil {
		t.Errorf("%s = %+v, want no reserved occurrence while the package is off", feedA, it)
	}
}

// Scenario: the package is on; a pending change does not change what the quarter hour plans.
func TestTickPlansAsBeforeWhileThePackageIsOn(t *testing.T) {
	f := offFixture(t, false, true)

	f.tick()

	wantRequest(t, f.last(), "scheduled", []string{feedA}, nil)
	wantItem(t, f.items(), feedA, schedule.Item{PendingOccurrence: new(occ10)})
}

// Scenario: Core refuses the apply of a switched-off package (recovery, a status it cannot read).
//
// GIVEN the master switch is off, a change waits for an apply and Core refuses to start an Update
// WHEN the quarter hour ticks
// THEN the log says the apply was not started and why, as for every Update the quarter hour cannot start.
func TestTickLogsAnApplyItCannotStartWhileThePackageIsOff(t *testing.T) {
	f := offFixture(t, true, true)
	refused := errors.New("refused for the test")
	f.setStartErr(refused)

	if err := f.s.Tick(); !errors.Is(err, refused) {
		t.Errorf("Tick = %v, want the refusal, as for every Update the quarter hour cannot start", err)
	}
	if log := f.logText(); !strings.Contains(log, "scheduler: the apply Update was not started: refused for the test") {
		t.Errorf("log = %q, want the refused apply named with its reason", log)
	}
}

// Scenario: an Update finished while the package is off and no change waits, and its completion is still to be recorded.
//
// GIVEN the master switch is off, nothing waits for an apply and a worker's completion receipt is retained
// WHEN the quarter hour ticks
// THEN the receipt is recorded, as every quarter hour records one, and no Update is requested.
func TestTickRecordsARetainedCompletionWhileThePackageIsOff(t *testing.T) {
	f := newFixture(t, allEntries(), stateText(map[string]string{feedA: pending(occ10)}))
	logPath := filepath.Join(t.TempDir(), "update.log")
	f.s.cfg.LogPath = logPath
	f.s.cfg.Off = func() (bool, bool) { return true, false }
	writeReceipt(t, logPath, receipt(occ10))

	f.tick()

	finished, completed := int64(50), occ10
	wantItem(t, f.items(), feedA, schedule.Item{LastSuccessfulCheck: &finished, LastCompletedOccurrence: &completed, CompletionOutcome: schedule.Success})
	if reqs := f.requests(); len(reqs) != 0 {
		t.Errorf("the package is off with nothing pending, yet %+v was requested", reqs)
	}
}

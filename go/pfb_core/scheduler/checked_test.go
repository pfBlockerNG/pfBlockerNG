package scheduler

import (
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/schedule"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// Scenario Outline: a check that an Update made outside the schedule (issue #5886)
//
//	Given feedA and extra:dcc with an occurrence that is due, feedB with an older check, and feedC without a state
//	When an Update that captured feedA's occurrence reports all but extra:bl as checked, and it succeeded or its apply deferred
//	Then each has the Update's time as its last successful check, what was due stays due, and an ID that is none of a feed or an Extra is left out
func TestACheckOutsideTheScheduleStampsTheTimeAndLeavesWhatIsDue(t *testing.T) {
	for name, runErr := range map[string]error{"succeeded": nil, "deferred": update.ErrDeferred} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, allEntries(), stateText(map[string]string{feedA: pending(occ10), dcc: pending(occ03),
				feedB: `{"last_successful_check":7}`, bl: completed(occ03)}))
			at := nowT.Unix()
			if err := f.s.reconcile(at, map[string]int64{feedA: occ10},
				update.Result{Checked: []string{feedA, feedB, feedC, dcc, "custom:ipv4:G"}}, runErr); err != nil {
				t.Fatal(err)
			}
			st := f.items()
			wantItem(t, st, feedA, schedule.Item{LastSuccessfulCheck: &at, PendingOccurrence: &occ10})
			wantItem(t, st, dcc, schedule.Item{LastSuccessfulCheck: &at, PendingOccurrence: &occ03})
			wantItem(t, st, feedB, schedule.Item{LastSuccessfulCheck: &at})
			wantItem(t, st, feedC, schedule.Item{LastSuccessfulCheck: &at})
			wantItem(t, st, bl, schedule.Item{LastCompletedOccurrence: &occ03, CompletionOutcome: schedule.Success})
			if len(st) != 5 {
				t.Errorf("expected 5 items, actual %+v", st)
			}
		})
	}
}

// WHEN an Update reports both an outcome and a check of the feed whose occurrence it captured
// THEN the occurrence is completed with that outcome, and the check has the Update's time (issue #5886).
func TestACheckKeepsTheCompletionOfItsOutcome(t *testing.T) {
	for _, outcome := range []schedule.Outcome{schedule.Success, schedule.RetryCapReached} {
		f := newFixture(t, allEntries(), stateText(map[string]string{feedA: pending(occ10)}))
		at := nowT.Unix()
		if err := f.s.reconcile(at, map[string]int64{feedA: occ10},
			update.Result{Outcomes: map[string]string{feedA: string(outcome)}, Checked: []string{feedA}}, nil); err != nil {
			t.Fatal(err)
		}
		wantItem(t, f.items(), feedA, schedule.Item{LastSuccessfulCheck: &at, LastCompletedOccurrence: &occ10, CompletionOutcome: outcome})
	}
}

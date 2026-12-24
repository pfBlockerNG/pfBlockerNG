package scheduler

import (
	"fmt"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/schedule"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// Scenario: the daily extra:dcc run asked MaxMind for nothing (#5863).
//
// GIVEN a last check of the country data the day before, and extra:dcc due
// WHEN its Update reports the occurrence completed without a check
// THEN the time of the last check stays, the run is the last run, and extra:dcc is not started again before its next slot.
func TestARunWithoutACountryCheckKeepsTheLastCheckAndCountsAsRun(t *testing.T) {
	before := occ03 - 24*3600 + 60
	f := newFixture(t, allEntries(), stateText(map[string]string{feedA: completed(occ10), bl: completed(occ03),
		dcc: fmt.Sprintf(`{"last_successful_check":%d,"last_completed_occurrence":%d,"completion_outcome":"success"}`, before, before-60)}))
	f.tick()
	wantRequest(t, f.last(), "scheduled", nil, []string{dcc})
	if err := f.s.reconcile(nowT.Unix(), map[string]int64{dcc: occ03},
		update.Result{Outcomes: map[string]string{dcc: "retry-cap-reached"}}, nil); err != nil {
		t.Fatal(err)
	}
	wantItem(t, f.items(), dcc, schedule.Item{LastSuccessfulCheck: &before, LastCompletedOccurrence: &occ03, CompletionOutcome: schedule.RetryCapReached})
	v, err := f.s.View()
	if err != nil {
		t.Fatal(err)
	}
	if got := v.LastSuccessfulCheck[dcc]; got != before {
		t.Errorf("lastSuccessfulCheck = %d, want the last real check %d", got, before)
	}
	if got, want := v.Extras[dcc], (Entry{LastRun: occ03, NextDue: nextDCC}); got != want {
		t.Errorf("extra:dcc = %+v, want %+v", got, want)
	}
	f.setNow(nowT.Add(15 * time.Minute))
	f.tick()
	if n := len(f.requests()); n != 1 {
		t.Errorf("%d Updates requested, want extra:dcc not started again", n)
	}
}

// Scenario: a manual Update that no occurrence was captured for downloads the country data (#5863): its time is recorded,
// and the pending daily run stays due.
func TestAManualCountryDownloadIsACheck(t *testing.T) {
	f := newFixture(t, allEntries(), stateText(map[string]string{dcc: pending(occ03)}))
	at := nowT.Unix()
	if err := f.s.reconcile(at, nil, update.Result{Outcomes: map[string]string{dcc: "success"}}, nil); err != nil {
		t.Fatal(err)
	}
	wantItem(t, f.items(), dcc, schedule.Item{LastSuccessfulCheck: &at, PendingOccurrence: &occ03})
}

package main

import (
	"fmt"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// Issue #4599: Core starts the apply of a pending change itself (the PHP tick asked for it before). A change that waits for
// an apply counts as an owed apply: inside the apply window, with scheduled work on, a quiet quarter hour asks for the apply
// Update; outside the window it waits for it, as the apply record's "waiting" says.
//
// GIVEN no failed apply is owed and the platform reports a pending change
// WHEN the scheduler asks whether an apply is due
// THEN it is inside the window (an empty one is always open), and is not outside it or with scheduled work disabled.
func TestAPendingChangeIsAppliedInsideTheApplyWindow(t *testing.T) {
	now := time.Now().UTC().Add(time.Hour)
	outside := fmt.Sprintf("%02d:%02d-%02d:%02d", now.Hour(), now.Minute(), now.Add(time.Minute).Hour(), now.Add(time.Minute).Minute())
	dir := t.TempDir() // no updater.json: no failed apply is owed
	utc := func() *time.Location { return time.UTC }
	for _, tc := range []struct {
		name string
		b    owedBackend
		want bool
	}{
		{"pending, the window open", owedBackend{pending: true}, true},
		{"nothing pending, the window open", owedBackend{}, false},
		{"pending, outside the window", owedBackend{pending: true, window: outside}, false},
		{"pending, scheduled work disabled", owedBackend{pending: true, scheduledOff: true}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, err := settings.Load(tc.b, settings.Production())
			if err != nil {
				t.Fatal(err)
			}
			if got := applyOwed(dir, st, utc)(); got != tc.want {
				t.Errorf("%s: an apply is due = %t, want %t", tc.name, got, tc.want)
			}
		})
	}
}

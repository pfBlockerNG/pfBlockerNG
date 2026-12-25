package main

import (
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// Issue #4599: Core starts the apply of a pending change itself (the PHP tick asked for it before). A change that waits for
// an apply counts as an owed apply: with scheduled work on, a quiet quarter hour asks for the apply Update.
//
// GIVEN no failed apply is owed and the platform reports a pending change
// WHEN the scheduler asks whether an apply is due
// THEN it is, unless scheduled work is disabled.
func TestAPendingChangeIsAppliedByAQuietQuarterHour(t *testing.T) {
	dir := t.TempDir() // no updater.json: no failed apply is owed
	for _, tc := range []struct {
		name string
		b    owedBackend
		want bool
	}{
		{"pending", owedBackend{pending: true}, true},
		{"nothing pending", owedBackend{}, false},
		{"pending, scheduled work disabled", owedBackend{pending: true, scheduledOff: true}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, err := settings.Load(tc.b, settings.Production())
			if err != nil {
				t.Fatal(err)
			}
			if got := applyOwed(dir, st)(); got != tc.want {
				t.Errorf("%s: an apply is due = %t, want %t", tc.name, got, tc.want)
			}
		})
	}
}

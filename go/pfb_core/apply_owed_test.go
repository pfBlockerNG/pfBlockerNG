package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// owedBackend answers the ingest settings applyOwed reads.
type owedBackend struct {
	off, scheduledOff bool
	pending           bool // the platform holds a change that waits for an apply (Stored.PendingApply)
}

func (b owedBackend) Read(context.Context) (settings.Stored, error) {
	v := map[string]any{"packageDisabled": b.off, "scheduledWorkDisabled": b.scheduledOff}
	ingest := map[string]json.RawMessage{}
	for k, x := range v {
		ingest[k], _ = json.Marshal(x)
	}
	return settings.Stored{Initialized: true, Revision: 1, PendingApply: b.pending,
		Projections: map[string]map[string]json.RawMessage{"ingest": ingest}}, nil
}

func (owedBackend) Write(context.Context, uint64, map[string]map[string]any, settings.Renamed) (uint64, error) {
	return 0, errors.New("not writable")
}

// Issue #4598: Core retries an owed apply. While the package is off the owed apply is a takedown that failed, which is retried
// too (issue #4563); scheduled work disabled stops it either way.
//
// GIVEN the Updater's state owes an apply
// WHEN the scheduler asks whether an apply is owed
// THEN it is, with the package on or off, unless scheduled work is disabled.
func TestAnOwedApplyIsRetriedUnlessScheduledWorkIsDisabled(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "updater.json"), []byte(`{"pendingFeeds":[],"applyOwed":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		b    owedBackend
		want bool
	}{
		{"the package on", owedBackend{}, true},
		{"the package off", owedBackend{off: true}, true},
		{"the package off, scheduled work disabled", owedBackend{off: true, scheduledOff: true}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, err := settings.Load(tc.b, settings.Production())
			if err != nil {
				t.Fatal(err)
			}
			if got := applyOwed(dir, st)(); got != tc.want {
				t.Errorf("%s, applyOwed = %t, want %t", tc.name, got, tc.want)
			}
		})
	}
}

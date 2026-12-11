package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// owedBackend answers the ingest settings applyOwed reads.
type owedBackend struct {
	off, scheduledOff bool
	window            string
	pending           bool // the platform holds a change that waits for an apply (Stored.PendingApply)
}

func (b owedBackend) Read(context.Context) (settings.Stored, error) {
	v := map[string]any{"packageDisabled": b.off, "scheduledWorkDisabled": b.scheduledOff, "applyWindow": b.window}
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

// Issue #4598: Core retries an owed apply inside the apply window, as the pending path does. While the package is off the
// owed apply is a takedown that failed, which runs whatever the window, as a pending one does (issue #4563); scheduled work
// disabled stops it either way.
//
// GIVEN the Updater's state owes an apply and now is outside the apply window
// WHEN the scheduler asks whether an apply is owed
// THEN it is while the package is off, unless scheduled work is disabled, and is not while the package is on.
func TestAnOwedTakedownIsRetriedOutsideTheApplyWindow(t *testing.T) {
	now := time.Now().UTC().Add(time.Hour)
	outside := fmt.Sprintf("%02d:%02d-%02d:%02d", now.Hour(), now.Minute(), now.Add(time.Minute).Hour(), now.Add(time.Minute).Minute())
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "updater.json"), []byte(`{"pendingFeeds":[],"applyOwed":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	utc := func() *time.Location { return time.UTC }
	for _, tc := range []struct {
		name string
		b    owedBackend
		want bool
	}{
		{"the package on", owedBackend{window: outside}, false},
		{"the package off", owedBackend{off: true, window: outside}, true},
		{"the package off, scheduled work disabled", owedBackend{off: true, scheduledOff: true, window: outside}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, err := settings.Load(tc.b, settings.Production())
			if err != nil {
				t.Fatal(err)
			}
			if got := applyOwed(dir, st, utc)(); got != tc.want {
				t.Errorf("outside the window %s, applyOwed = %t, want %t", outside, got, tc.want)
			}
		})
	}
}

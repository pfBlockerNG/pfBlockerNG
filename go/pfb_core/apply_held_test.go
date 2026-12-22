package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// Issue #5486: a download held back outside the apply window counts as an owed apply, whatever the platform reports, so a
// quiet quarter hour inside the window asks for the apply Update that builds it. Its other conditions stay: scheduled work
// on, and now inside the window. It is scheduled work: a switched-off package and an HA receive's notice do not start an
// apply for it, and feeds that stay pending after the apply Update that tried them (nothing held back) ask for none.
//
// GIVEN the Updater's state holds a pending feed, held back or not, and the platform reports no pending change
// WHEN the scheduler asks whether an apply is owed, or an HA receive's notice asks whether one is due
// THEN only the held-back download, inside the window, with scheduled work and the package on, makes the scheduled apply owed.
func TestAHeldBackDownloadIsAppliedInsideTheApplyWindow(t *testing.T) {
	now := time.Now().UTC().Add(time.Hour)
	outside := fmt.Sprintf("%02d:%02d-%02d:%02d", now.Hour(), now.Minute(), now.Add(time.Minute).Hour(), now.Add(time.Minute).Minute())
	utc := func() *time.Location { return time.UTC }
	const heldBack, leftPending = `{"pendingFeeds":["ipv4:A_v4"],"applyHeld":true}`, `{"pendingFeeds":["ipv4:A_v4"]}`
	for _, tc := range []struct {
		name, state string
		b           owedBackend
		notice      bool // the HA receive's test (applyDue with scheduled false) instead of the quarter hour's
		want        bool
	}{
		{"held back, the window open", heldBack, owedBackend{}, false, true},
		{"held back, outside the window", heldBack, owedBackend{window: outside}, false, false},
		{"held back, scheduled work disabled", heldBack, owedBackend{scheduledOff: true}, false, false},
		{"held back, the package off", heldBack, owedBackend{off: true}, false, false},
		{"held back, an HA receive's notice", heldBack, owedBackend{}, true, false},
		{"left pending by an apply, the window open", leftPending, owedBackend{}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "updater.json"), []byte(tc.state), 0o600); err != nil {
				t.Fatal(err)
			}
			st, err := settings.Load(tc.b, settings.Production())
			if err != nil {
				t.Fatal(err)
			}
			due := applyOwed(dir, st, utc)
			if tc.notice {
				due = applyDue(dir, st, utc, false)
			}
			if got := due(); got != tc.want {
				t.Errorf("%s: an apply is due = %t, want %t", tc.name, got, tc.want)
			}
		})
	}
}

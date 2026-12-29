package main

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// offBackend answers ingest.packageDisabled and the platform's pending apply from values the test changes.
type offBackend struct {
	mu           sync.Mutex
	off, pending bool
	scheduledOff bool // scheduledWorkDisabled, of ingest and of maintenance
	missed       bool // maintenance read the switch before it was set
	reads        int
}

func (b *offBackend) Read(context.Context) (settings.Stored, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.reads++
	raw, _ := json.Marshal(b.off)
	sched, _ := json.Marshal(b.scheduledOff)
	maintenance, _ := json.Marshal(b.scheduledOff && !b.missed)
	return settings.Stored{Initialized: true, Revision: uint64(b.reads), PendingApply: b.pending,
		Projections: map[string]map[string]json.RawMessage{"ingest": {"packageDisabled": raw, "scheduledWorkDisabled": sched},
			"maintenance": {"scheduledWorkDisabled": maintenance}}}, nil
}

func (b *offBackend) Write(context.Context, uint64, map[string]map[string]any, settings.Renamed) (uint64, error) {
	return 0, errors.New("not writable")
}

func (b *offBackend) set(off, pending bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.off, b.pending = off, pending
}

// Issue #4563: the scheduler's quarter hour decides from the settings as the backend holds them now, not as Core read them
// last: the save that turns the package off marks its change pending after it told Core the settings changed.
//
// GIVEN Core read the package on with nothing pending
// WHEN the backend then holds the package off, with or without a pending change, or on again
// THEN packageOff reports what the backend holds now.
func TestPackageOffReadsTheSwitchAndThePendingApplyAgain(t *testing.T) {
	b := &offBackend{}
	st, err := settings.Load(b, settings.Production())
	if err != nil {
		t.Fatal(err)
	}
	read := packageOff(t.TempDir(), st)
	for _, tc := range []struct{ off, pending bool }{{true, true}, {true, false}, {false, true}} {
		b.set(tc.off, tc.pending)
		if off, pending := read(); off != tc.off || pending != tc.pending {
			t.Errorf("the backend holds off=%t pending=%t; packageOff = off=%t pending=%t", tc.off, tc.pending, off, pending)
		}
	}
}

// Issue #4563: the apply a switched-off package's quarter hour starts is scheduled work, so the cron-disable sentinel stops it
// as it stops every scheduled Update.
//
// GIVEN the package is off with a change pending
// WHEN scheduled work is disabled
// THEN packageOff reports the package off with no apply to start.
func TestPackageOffStartsNoApplyWhileScheduledWorkIsDisabled(t *testing.T) {
	b := &offBackend{off: true, pending: true, scheduledOff: true}
	st, err := settings.Load(b, settings.Production())
	if err != nil {
		t.Fatal(err)
	}
	if off, pending := packageOff(t.TempDir(), st)(); !off || pending {
		t.Errorf("scheduled work is disabled; packageOff = off=%t pending=%t, want off=true pending=false", off, pending)
	}
}

// Issue #5713: a settings file has no pendingApply; its token stands for it, on the same path.
//
// GIVEN a settings file that turns the package off and holds a token no apply has applied
// WHEN the scheduler's quarter hour reads the switch
// THEN packageOff reports an apply to start, and none while scheduled work is disabled or once that token was applied.
func TestPackageOffStartsTheApplyOfASettingsFilesToken(t *testing.T) {
	file := filepath.Join(t.TempDir(), "settings")
	for _, disabled := range []bool{false, true} {
		replaceFile(t, file, tokenDocument(t, `"tok-A"`, map[string]any{
			"ingest": map[string]any{"packageDisabled": true, "scheduledWorkDisabled": disabled}}), 0o600)
		st, err := settings.Load(&settings.PlatformFile{Path: file}, settings.Production())
		if err != nil {
			t.Fatal(err)
		}
		if off, pending := packageOff(t.TempDir(), st)(); !off || pending == disabled {
			t.Errorf("scheduledWorkDisabled %t: packageOff = off=%t pending=%t, want off=true pending=%t", disabled, off, pending, !disabled)
		}
	}
	replaceFile(t, file, tokenDocument(t, `"tok-A"`, map[string]any{"ingest": map[string]any{"packageDisabled": true}}), 0o600)
	st, err := settings.Load(&settings.PlatformFile{Path: file}, settings.Production())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "updater.json"), `{"appliedToken":"tok-A"}`)
	if off, pending := packageOff(dir, st)(); !off || pending {
		t.Errorf("the token was applied: packageOff = off=%t pending=%t, want off=true pending=false", off, pending)
	}
}

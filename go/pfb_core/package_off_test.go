package main

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// offBackend answers ingest.packageDisabled and the platform's pending apply from values the test changes.
type offBackend struct {
	mu           sync.Mutex
	off, pending bool
	reads        int
}

func (b *offBackend) Read(context.Context) (settings.Stored, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.reads++
	raw, _ := json.Marshal(b.off)
	return settings.Stored{Initialized: true, Revision: uint64(b.reads), PendingApply: b.pending,
		Projections: map[string]map[string]json.RawMessage{"ingest": {"packageDisabled": raw}}}, nil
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
	read := packageOff(st)
	for _, tc := range []struct{ off, pending bool }{{true, true}, {true, false}, {false, true}} {
		b.set(tc.off, tc.pending)
		if off, pending := read(); off != tc.off || pending != tc.pending {
			t.Errorf("the backend holds off=%t pending=%t; packageOff = off=%t pending=%t", tc.off, tc.pending, off, pending)
		}
	}
}

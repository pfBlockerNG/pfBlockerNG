package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// Scenario (#4303): Unbound mode serves, with Unbound moved to loopback, and then an Up finds no plan (the Resolver was disabled, or
// pfB-DNS turned off, after Core asked). The Outpost drops its DNS listeners, so it gives Unbound back as well, and its record moves
// nothing at pfSense's next regeneration: port 53 is never left without a listener.
func TestAnUpWithNoPlanGivesBackTheUnboundTheOutpostMoved(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freePort(t)}
	l := newTestListeners(t, p)
	l.hook = filepath.Join(t.TempDir(), "pfb_core_include.inc")
	hookPlatform(t, l)
	askHeld(t, l, link.ListenersUp)

	p.mu.Lock()
	p.back = true
	p.mu.Unlock()
	if got := askHeld(t, l, link.ListenersUp); len(got) != 0 {
		t.Errorf("sockets %v with no plan, want none", got)
	}

	if got := p.unboundCalls(); len(got) < 2 || got[len(got)-1] != "start:free" {
		t.Errorf("Unbound calls %v, want Unbound started again once the listeners closed", got)
	}
	if got := takenClause(t, l.taken); got != "-" {
		t.Errorf("the takeover record holds %q with nothing serving port 53, want none", got)
	}
}

// Scenario: once Unbound is back the Resolver hook has nothing to do, so the Outpost takes it away; a package removal, which stops
// the Outpost, leaves no hook of its in the Resolver's chroot.
func TestTheOutpostTakesItsResolverHookAwayWithTheTakeover(t *testing.T) {
	for _, mode := range []string{"unbound", "standalone"} {
		t.Run(mode, func(t *testing.T) {
			p := &fakePlatform{mode: mode, port: freePort(t)}
			l := newTestListeners(t, p)
			l.hook = filepath.Join(t.TempDir(), "pfb_core_include.inc")
			hookPlatform(t, l)
			askHeld(t, l, link.ListenersUp)
			if _, err := os.Stat(l.hook); err != nil {
				t.Fatalf("the hook is not staged while the takeover lasts: %v", err)
			}

			l.stop()

			if _, err := os.Stat(l.hook); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the hook is still staged after Unbound is back: %v", err)
			}
		})
	}
}

// Scenario: every Up records the clause again while pfSense may be regenerating Unbound. A hook reading the record at that moment
// still finds the clause: the record is never seen without it while the takeover lasts.
func TestTheTakeoverRecordNeverReadsEmptyWhileItIsRewritten(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freePort(t)}
	l := newTestListeners(t, p)
	hookPlatform(t, l)
	askHeld(t, l, link.ListenersUp)

	want, _ := json.Marshal(map[string]string{"block": hookClause})
	var stop atomic.Bool
	var torn atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			if b, err := os.ReadFile(l.taken); err == nil && !slices.Equal(b, want) {
				torn.Add(1)
			}
		}
	}()
	for range 5000 {
		l.mu.Lock()
		l.take(hookClause)
		l.mu.Unlock()
	}
	stop.Store(true)
	wg.Wait()

	if n := torn.Load(); n != 0 {
		t.Errorf("a hook read the takeover record %d times without its clause while it was rewritten", n)
	}
}

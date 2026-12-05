package main

import (
	"path/filepath"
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
	if got := takenRecord(t, l.taken); got != "-" {
		t.Errorf("the takeover record holds %q with nothing serving port 53, want none", got)
	}
}

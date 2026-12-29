package main

import (
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// Scenario (#4303): Unbound mode serves, with Unbound moved to loopback, and then an Up finds no plan (the Resolver was disabled, or
// pfB-DNS turned off, after Core asked). The Outpost drops its DNS listeners, so it asks for Unbound's return as
// well: with pfB-DNS off, port 53 is never left without a listener.
func TestAnUpWithNoPlanGivesBackTheUnboundTheOutpostMoved(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freeport.Get(t)}
	l := newTestListeners(t, p)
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
}

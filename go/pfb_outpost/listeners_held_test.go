package main

import (
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// Scenario (#4672): pfB-DNS stays enabled while its gateway is down, so the settings job keeps Unbound off port 53 and says so. The
// Outpost still has Unbound: every reconcile after it asks again, so when pfB-DNS is turned off with no gateway running, the next
// reconcile gives Unbound its port back, and the ones after that leave Unbound alone.
func TestAnUnboundTheSettingsJobKeepsIsAskedForUntilItIsGivenBack(t *testing.T) {
	for mode, took := range map[string]string{"unbound": "move:bound", "standalone": "stop:bound"} {
		t.Run(mode, func(t *testing.T) {
			p := &fakePlatform{mode: mode, port: freeport.Get(t), keep: true}
			l := newTestListeners(t, p)
			askHeld(t, l, link.ListenersUp)
			askHeld(t, l, link.ListenersDown)
			if got := p.unboundCalls(); !slices.Equal(got, []string{took, "start:free"}) {
				t.Fatalf("Unbound calls %v at Core's Down, want one start, which leaves Unbound held", got)
			}
			if !portFree(t, p.port) {
				t.Errorf("plain DNS port %d is still held after Core stopped serving", p.port)
			}

			p.set(func(p *fakePlatform) { p.keep = false })
			askHeld(t, l, link.Listeners)
			askHeld(t, l, link.Listeners)
			if got := p.unboundCalls(); !slices.Equal(got, []string{took, "start:free", "start:free"}) {
				t.Errorf("Unbound calls %v, want one more start once pfB-DNS is off, and none after Unbound is back", got)
			}
		})
	}
}

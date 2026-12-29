package main

import (
	"fmt"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// An Up whose settings give pfB-DNS no plan (it was switched off, or a restore put the Resolver back, after Core asked) binds no
// DNS socket and leaves Unbound alone.
func TestAnUpWithNoPlanBindsNoDNSSocket(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freeport.Get(t), back: true}
	l := newTestListeners(t, p)
	if got := askHeld(t, l, link.ListenersUp); len(got) != 0 {
		t.Errorf("sockets %v with no plan, want none", got)
	}
	if got := p.unboundCalls(); len(got) != 0 {
		t.Errorf("Unbound calls %v with no plan, want none", got)
	}
}

// Scenario (#4303): Core's gateway serves and asks again (its rebound check after a settings or interface notice), then gives
// up waiting. That Up is not undone: the gateway keeps serving on its sockets, so the Outpost keeps them and Unbound stays stopped.
func TestAnUpCoreGaveUpOnWhileItServesIsNotUndone(t *testing.T) {
	p := &fakePlatform{mode: "standalone", port: freeport.Get(t)}
	l := newTestListeners(t, p)
	askHeld(t, l, link.ListenersUp)
	ctrl, core, err := link.Pair()
	if err != nil {
		t.Fatal(err)
	}
	_ = core.Close()
	answerListeners(link.Job{Name: link.ListenersUp}, ctrl, nil, l, t.Logf)
	if got := p.unboundCalls(); slices.Contains(got, "start:free") || slices.Contains(got, "start:bound") {
		t.Errorf("Unbound calls %v, want no start while Core's gateway serves", got)
	}
	if plain := fmt.Sprintf("tcp 127.0.0.1:%d", p.port); !slices.Contains(askHeld(t, l, link.Listeners), plain) {
		t.Errorf("the Outpost dropped %s while Core's gateway serves on it", plain)
	}
}

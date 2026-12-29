package main

import (
	"fmt"
	"net"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// unboundCalls is what the platform's Unbound was told so far.
func (p *fakePlatform) unboundCalls() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.unbound)
}

func (p *fakePlatform) set(f func(*fakePlatform)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f(p)
}

// portFree is whether nothing listens on 127.0.0.1:port over TCP.
func portFree(t *testing.T, port int) bool {
	t.Helper()
	c, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// Scenario (#4303): Core's gateway stops while the settings cannot be read (config.xml locked). Giving port 53 back needs no
// settings: the Outpost closes pfB-DNS's sockets and starts Unbound again all the same.
func TestPort53GoesBackToUnboundWhileTheSettingsCannotBeRead(t *testing.T) {
	for _, end := range []string{"down", "core exit"} {
		t.Run(end, func(t *testing.T) {
			p := &fakePlatform{mode: "standalone", port: freeport.Get(t)}
			l := newTestListeners(t, p)
			askHeld(t, l, link.ListenersUp)
			p.set(func(p *fakePlatform) { p.fail = true })
			if end == "down" {
				askHeld(t, l, link.ListenersDown)
			} else {
				l.coreGone()
			}
			if got := p.unboundCalls(); !slices.Equal(got, []string{"stop:bound", "start:free"}) {
				t.Errorf("Unbound calls %v, want it started again once plain DNS was closed", got)
			}
			if !portFree(t, p.port) {
				t.Errorf("plain DNS port %d is still held after Core stopped serving", p.port)
			}
		})
	}
}

// Scenario (#4303): the pfB-DNS mode changes while Core's gateway serves. A reconcile before Core's next Up leaves Unbound and
// port 53 as the serving gateway has them; the Up that follows Core's restart in the new mode takes over, or the Down before it
// gives back.
func TestAModeChangeWaitsForCoresNextUp(t *testing.T) {
	t.Run("unbound to standalone", func(t *testing.T) {
		p := &fakePlatform{mode: "unbound", port: freeport.Get(t)}
		l := newTestListeners(t, p)
		askHeld(t, l, link.ListenersUp)
		p.set(func(p *fakePlatform) { p.mode = "standalone" })
		askHeld(t, l, link.Listeners)
		if got := p.unboundCalls(); !slices.Equal(got, []string{"move:bound"}) {
			t.Fatalf("Unbound calls %v before Core's next Up, want only the takeover's move: the Unbound-mode gateway still forwards to it", got)
		}
		askHeld(t, l, link.ListenersDown)
		askHeld(t, l, link.ListenersUp)
		if got := p.unboundCalls(); !slices.Equal(got, []string{"move:bound", "start:free", "stop:bound"}) {
			t.Errorf("Unbound calls %v, want it given back at Core's Down and one stop at Core's Up in Standalone", got)
		}
	})
	t.Run("standalone to unbound", func(t *testing.T) {
		p := &fakePlatform{mode: "standalone", port: freeport.Get(t)}
		l := newTestListeners(t, p)
		askHeld(t, l, link.ListenersUp)
		p.set(func(p *fakePlatform) { p.mode = "unbound" })
		got := askHeld(t, l, link.Listeners)
		if calls := p.unboundCalls(); !slices.Equal(calls, []string{"stop:bound"}) {
			t.Fatalf("Unbound calls %v before Core's next Up, want only the takeover's stop", calls)
		}
		if plain := fmt.Sprintf("tcp 127.0.0.1:%d", p.port); !slices.Contains(got, plain) {
			t.Errorf("sockets %v before Core's next Up, want the serving gateway's %s kept", got, plain)
		}
		askHeld(t, l, link.ListenersDown)
		askHeld(t, l, link.ListenersUp)
		if calls := p.unboundCalls(); !slices.Equal(calls, []string{"stop:bound", "start:free", "move:bound"}) {
			t.Errorf("Unbound calls %v, want it started again at Core's Down and moved at Core's Up in Unbound mode", calls)
		}
	})
}

// An Unbound that cannot be started again is tried again at the next reconcile.
func TestAnUnboundThatDidNotStartIsStartedAtTheNextReconcile(t *testing.T) {
	p := &fakePlatform{mode: "standalone", port: freeport.Get(t), noStart: 1}
	l := newTestListeners(t, p)
	askHeld(t, l, link.ListenersUp)
	askHeld(t, l, link.ListenersDown)
	askHeld(t, l, link.Listeners)
	if got := p.unboundCalls(); !slices.Equal(got, []string{"stop:bound", "start:free", "start:free"}) {
		t.Errorf("Unbound calls %v, want the failed start tried again", got)
	}
}

// Scenario (#4303): Core asks for its listeners and exits before the answer reaches it. The Up it never received is undone: the
// Outpost holds no DNS socket and Unbound has port 53 back.
func TestAnUpCoreNeverReceivedIsUndone(t *testing.T) {
	p := &fakePlatform{mode: "standalone", port: freeport.Get(t)}
	l := newTestListeners(t, p)
	ctrl, core, err := link.Pair()
	if err != nil {
		t.Fatal(err)
	}
	_ = core.Close()
	answerListeners(link.Job{Name: link.ListenersUp}, ctrl, nil, l, t.Logf)
	if got := p.unboundCalls(); !slices.Equal(got, []string{"stop:bound", "start:free"}) {
		t.Errorf("Unbound calls %v, want it started again", got)
	}
	if !portFree(t, p.port) {
		t.Errorf("plain DNS port %d is still held for a Core that never received it", p.port)
	}
}

package main

import (
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// Scenario (#4303): the Outpost stopped Unbound for Standalone and died (a crash, SIGKILL); daemon(8) starts a new one. When the
// new Core's gateway does not serve (its start failed: Down), the new Outpost gives Unbound back all the same: the takeover
// outlives the process that made it.
func TestANewOutpostGivesBackTheUnboundItsPredecessorStopped(t *testing.T) {
	p := &fakePlatform{mode: "standalone", port: freePort(t)}
	pkg, run := t.TempDir(), t.TempDir()
	open := func() *listeners {
		l := newListeners(pkg, run, t.Logf)
		l.settings = p.settings(t)
		return l
	}
	died := open()
	_, files, _ := died.ask(link.ListenersUp)
	closeAll(files)
	died.mu.Lock()
	for key, f := range died.held { // the process is gone: so are its sockets
		died.drop(key, f)
	}
	died.mu.Unlock()

	next := open()
	t.Cleanup(next.stop)
	_, files, _ = next.ask(link.ListenersDown)
	closeAll(files)
	if got := p.unboundCalls(); !slices.Equal(got, []string{"stop:free", "start:free"}) {
		t.Errorf("Unbound calls %v, want the new Outpost to start the Unbound its predecessor stopped", got)
	}
}

package main

import (
	"os"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// Scenario (#4303): the Outpost stops while a reconcile for a late Up still reads its settings. Once stopped it holds nothing and
// leaves Unbound running: that reconcile, when its read returns, binds nothing and stops nothing.
func TestAReconcileThatEndsAfterTheOutpostStoppedTakesNothingOver(t *testing.T) {
	p := &fakePlatform{mode: "standalone", port: freeport.Get(t), gate: make(chan struct{}), entered: make(chan struct{}, 4)}
	l := newTestListeners(t, p)
	asked := make(chan []*os.File, 1)
	go func() {
		_, files, _ := l.ask(link.ListenersUp)
		asked <- files
	}()
	select {
	case <-p.entered:
	case <-time.After(watchdog):
		t.Fatal("STUCK/ENVIRONMENT: the Up's reconcile never read its settings")
	}

	l.stop()
	close(p.gate)
	select {
	case files := <-asked:
		closeAll(files)
	case <-time.After(watchdog):
		t.Fatal("STUCK/ENVIRONMENT: the Up was never answered")
	}

	l.mu.Lock()
	held := len(l.held)
	l.mu.Unlock()
	if got := p.unboundCalls(); len(got) != 0 || held != 0 {
		t.Errorf("after the stop: Unbound calls %v and %d sockets held, want none of either", got, held)
	}
}

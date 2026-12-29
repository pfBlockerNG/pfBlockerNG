package main

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
)

// Scenario (#4303): the Outpost stopped Unbound for Standalone and died; daemon(8) starts a new one, which cannot start Core (its
// program is gone). No gateway serves, so the new Outpost gives Unbound back all the same.
func TestAnOutpostThatCannotStartCoreGivesBackTheUnboundItsPredecessorStopped(t *testing.T) {
	p := &fakePlatform{mode: "standalone", port: freeport.Get(t)}
	pkg, run := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(run, "unbound.taken"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	l := newListeners(pkg, run, "", t.Logf)
	l.settings = p.settings(t)
	t.Cleanup(l.stop)
	s := &supervisor{core: filepath.Join(pkg, "absent"), pidfile: filepath.Join(run, "pfb_core.pid"), logf: t.Logf, listeners: l}

	s.once(context.Background())

	if got := p.unboundCalls(); !slices.Equal(got, []string{"start:free"}) {
		t.Errorf("Unbound calls %v once Core could not start, want the Unbound its predecessor stopped started again", got)
	}
}

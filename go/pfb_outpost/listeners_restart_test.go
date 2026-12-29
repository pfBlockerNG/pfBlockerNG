package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// Scenario (#4303): the Outpost took Unbound's port (Standalone: stopped it; Unbound mode: moved it) and died (a crash, SIGKILL);
// daemon(8) starts a new one. When the new Core's gateway does not serve (its start failed: Down), the new Outpost gives Unbound back
// all the same: the takeover outlives the process that made it.
func TestANewOutpostGivesBackTheUnboundItsPredecessorTook(t *testing.T) {
	for mode, took := range map[string]string{"standalone": "stop:bound", "unbound": "move:bound"} {
		t.Run(mode, func(t *testing.T) {
			p := &fakePlatform{mode: mode, port: freeport.Get(t)}
			pkg, run := t.TempDir(), t.TempDir()
			open := func() *listeners {
				l := newListeners(pkg, run, "", t.Logf)
				l.settings = p.settings(t)
				return l
			}
			died := open()
			b, files, _ := died.ask(link.ListenersUp)
			closeAll(files)
			addr := fmt.Sprintf("127.0.0.1:%d", p.port)
			pair := slices.Contains(b.Sockets, link.Socket{Kind: "tcp", Addr: addr}) && slices.Contains(b.Sockets, link.Socket{Kind: "udp", Addr: addr})
			if _, err := os.Stat(filepath.Join(run, "unbound.taken")); !pair || err != nil || !slices.Equal(p.unboundCalls(), []string{took}) {
				t.Fatalf("before the crash: sockets %v, Unbound calls %v, takeover record %v; want both halves of plain DNS held, Unbound taken over and recorded",
					b.Sockets, p.unboundCalls(), err)
			}
			died.mu.Lock()
			for key, f := range died.held { // the process is gone: so are its sockets
				died.drop(key, f)
			}
			died.mu.Unlock()

			next := open()
			t.Cleanup(next.stop)
			_, files, _ = next.ask(link.ListenersDown)
			closeAll(files)
			if got := p.unboundCalls(); !slices.Equal(got, []string{took, "start:free"}) {
				t.Errorf("Unbound calls %v, want the new Outpost to give back the Unbound its predecessor took", got)
			}
		})
	}
}

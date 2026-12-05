package main

import (
	"encoding/json"
	"os"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// Scenario: the clause changes while the takeover lasts (an ACL or EDNS change), so an Up records a shorter or a longer one. A hook
// reading the record at that moment finds the old clause or the new one, whole, under the Outpost's lock: never a record it cannot
// read, which would move nothing and give Unbound the port pfB-DNS holds.
func TestATakeoverRecordWhoseClauseChangesIsAlwaysReadWhole(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freePort(t)}
	l := newTestListeners(t, p)
	hookPlatform(t, l)
	askHeld(t, l, link.ListenersUp)
	clauses := []string{hookClause + "\naccess-control: 2001:db8:51:1::/64 allow\naccess-control: 2001:db8:52:1::/64 allow", "server:\n# x"}
	l.mu.Lock()
	l.take(clauses[1])
	l.mu.Unlock()

	var stop atomic.Bool
	var torn, unlocked atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			b, err := os.ReadFile(l.taken)
			var rec struct{ Block string }
			if err != nil || json.Unmarshal(b, &rec) != nil || (rec.Block != clauses[0] && rec.Block != clauses[1]) {
				torn.Add(1)
			} else if !locked(t, l.taken+".lock") {
				unlocked.Add(1)
			}
		}
	}()
	for i := range 4000 {
		l.mu.Lock()
		l.take(clauses[i%2])
		l.mu.Unlock()
	}
	stop.Store(true)
	wg.Wait()

	if n := torn.Load(); n != 0 {
		t.Errorf("a hook read the takeover record %d times missing or torn while its clause changed", n)
	}
	if n := unlocked.Load(); n != 0 {
		t.Errorf("a hook found the takeover record %d times without the Outpost's lock", n)
	}
}

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// Scenario: pfSense checks the Resolver hook with `php -l` and only then require_once's it, inside its regeneration with Unbound
// stopped. A hook the Outpost stages again (an Outpost upgrade, a new record path) is never read half written: a reader finds the
// old hook or the new one, whole.
func TestTheResolverHookIsNeverReadHalfWritten(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freePort(t)}
	l := newTestListeners(t, p)
	l.hook = filepath.Join(t.TempDir(), "pfb_core_include.inc")
	records := []string{filepath.Join(t.TempDir(), "a.taken"), filepath.Join(t.TempDir(), "b.taken")}
	staged := func(record string) []byte {
		return []byte(strings.ReplaceAll(hookSource, "'@TAKEN@'", "'"+record+"'"))
	}
	l.taken = records[0]
	l.stageHook()

	var stop atomic.Bool
	var torn atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			if b, err := os.ReadFile(l.hook); err != nil || !(bytes.Equal(b, staged(records[0])) || bytes.Equal(b, staged(records[1]))) {
				torn.Add(1)
			}
		}
	}()
	for i := range 2000 {
		l.mu.Lock()
		l.taken = records[i%2]
		l.stageHook()
		l.mu.Unlock()
	}
	stop.Store(true)
	wg.Wait()

	if n := torn.Load(); n != 0 {
		t.Errorf("the Resolver hook was read %d times missing or half written while it was staged again", n)
	}
}

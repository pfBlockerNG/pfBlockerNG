package main

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// A flush Core sends after it stopped the bouncer runs after the load the bouncer sent first, even while that load is
// still in pfctl: the table ends empty, never refilled behind the flush.
func TestAFlushSentDuringALoadRunsAfterIt(t *testing.T) {
	p, f := newFakeTables(t)
	loading, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	releaseLoad := func() { once.Do(func() { close(release) }) }
	p.run = func(ctx context.Context, args ...string) ([]byte, error) {
		if slices.Contains(args, "replace") {
			close(loading)
			select {
			case <-release:
			case <-ctx.Done():
			}
		}
		return f.run(ctx, args...)
	}
	old := pf
	pf = p
	t.Cleanup(func() { pf = old })
	c := serving(t, t.TempDir())
	ctx, cancel := context.WithCancel(context.Background())
	var asks sync.WaitGroup
	t.Cleanup(func() { releaseLoad(); cancel(); asks.Wait() }) // runs first: no request outlives the test, even a failed one
	replaced, flushed := make(chan error, 1), make(chan error, 1)
	asks.Go(func() {
		_, err := link.AskTables(ctx, c, []string{"replace", "v4"}, []byte("192.0.2.1\n"))
		replaced <- err
	})
	<-loading
	tablesTurn.mu.Lock()
	load := tablesTurn.last
	tablesTurn.mu.Unlock()
	asks.Go(func() {
		_, err := link.AskTables(ctx, c, []string{"flush", "v4"}, nil)
		flushed <- err
	})
	queued := func() bool { tablesTurn.mu.Lock(); defer tablesTurn.mu.Unlock(); return tablesTurn.last != load }
	for deadline := time.Now().Add(time.Minute); !queued(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("STUCK: the Outpost did not queue the flush within a minute")
		}
	}
	select {
	case err := <-flushed:
		t.Fatalf("flush answered (%v) while the load before it was still in pfctl", err)
	default:
	}
	releaseLoad()
	if err := <-replaced; err != nil {
		t.Fatalf("replace = %v", err)
	}
	if err := <-flushed; err != nil {
		t.Fatalf("flush = %v", err)
	}
	assertTable(t, f, "crowdsec_v4")
}

package main

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// A flush Core sends after it stopped the bouncer runs after the load the bouncer sent first, even while that load is
// still in pfctl: the table ends empty, never refilled behind the flush.
func TestAFlushSentDuringALoadRunsAfterIt(t *testing.T) {
	p, f := newFakeTables(t)
	loading, release := make(chan struct{}), make(chan struct{})
	p.run = func(ctx context.Context, args ...string) ([]byte, error) {
		if slices.Contains(args, "replace") {
			close(loading)
			<-release
		}
		return f.run(ctx, args...)
	}
	old := pf
	pf = p
	t.Cleanup(func() { pf = old })
	c := serving(t, t.TempDir())
	replaced, flushed := make(chan error, 1), make(chan error, 1)
	go func() {
		_, err := link.AskTables(context.Background(), c, []string{"replace", "v4"}, []byte("192.0.2.1\n"))
		replaced <- err
	}()
	<-loading
	go func() {
		_, err := link.AskTables(context.Background(), c, []string{"flush", "v4"}, nil)
		flushed <- err
	}()
	select {
	case err := <-flushed:
		t.Fatalf("flush answered (%v) while the load before it was still in pfctl", err)
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	if err := <-replaced; err != nil {
		t.Fatalf("replace = %v", err)
	}
	if err := <-flushed; err != nil {
		t.Fatalf("flush = %v", err)
	}
	assertTable(t, f, "crowdsec_v4")
}

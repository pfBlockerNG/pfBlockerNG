package main

import (
	"errors"
	"testing"
)

// A bouncer that stopped on its own (a panic) is stopped through Stop before Core starts another: Stop ends what it left
// running, its SPOA listener among them, which would otherwise hold the port the new bouncer binds.
func TestABouncerThatStoppedOnItsOwnIsStoppedBeforeTheNextStarts(t *testing.T) {
	h := newCSHarness(t, bouncerOn("https://lapi.test/"), true)
	h.next()
	b := <-h.started
	b.once.Do(func() { close(b.done) })
	if e := h.next(); e != "start https://lapi.test/" {
		t.Fatalf("event = %q; want the bouncer started again", e)
	}
	select {
	case <-b.stops:
	default:
		t.Fatal("the bouncer that stopped on its own was never stopped")
	}
}

// A flush that failed is tried again: the tables of a bouncer turned off must not keep their bans.
func TestAFailedFlushIsTriedAgain(t *testing.T) {
	h := newCSHarness(t, bouncerOn("https://lapi.test/"), true)
	h.next()
	<-h.started
	h.mu.Lock()
	h.flushes = []error{errors.New("pfctl: timed out")}
	h.mu.Unlock()
	h.set(map[string]any{}, true)
	if e := h.next(); e != "flush failed" {
		t.Fatalf("event = %q; want the failed flush", e)
	}
	if e := h.next(); e != "flush" {
		t.Fatalf("event = %q; want the flush tried again", e)
	}
}

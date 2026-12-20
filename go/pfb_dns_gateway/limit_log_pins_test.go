package main

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

// thirty is the decided floor, written out so a change of limitLogInterval cannot hide inside the tests that name it.
const thirty = 30 * time.Second

// The floor is 30s, not "whatever limitLogInterval currently is". A burst 1ns inside 30s adds no line; one at 30s does.
func TestALimitLineIsOnePerThirtySeconds(t *testing.T) {
	logs := &capturedLog{}
	g := newGateway(nil, nil, nil, time.Second, logs.logf)
	clock := newStepClock()
	g.now = clock.read
	a := netip.MustParseAddr("192.0.2.7")
	lines := func() int { return strings.Count(logs.joined(), "client address limit") }
	round := func() {
		t.Helper()
		if !g.udpAddrs.take(a, 1, "UDP queries", g.logf) || g.udpAddrs.take(a, 1, "UDP queries", g.logf) {
			t.Fatal("a share of 1: the first slot must be granted and the second refused")
		}
		g.udpAddrs.release(a)
	}
	round()
	clock.advance(thirty - time.Nanosecond)
	round()
	if n := lines(); n != 1 {
		t.Fatalf("a burst 1 ns inside 30s brought the lines to %d, want 1", n)
	}
	clock.advance(time.Nanosecond)
	round()
	if n := lines(); n != 2 {
		t.Fatalf("a burst at 30s brought the lines to %d, want 2", n)
	}
}

// A refusal while the burst is already latched must not call due(). Otherwise the floor moves to that refusal, and the
// next burst after the drain is held for another 30s measured from the refusal instead of from the line.
func TestALatchedBurstDoesNotRearmTheFloor(t *testing.T) {
	logs := &capturedLog{}
	g := newGateway(nil, nil, nil, time.Second, logs.logf)
	clock := newStepClock()
	g.now = clock.read
	lines := func() int { return strings.Count(logs.joined(), "DoH client limit") }
	fill := func() {
		t.Helper()
		for i := range maxDoHConns {
			if !g.dohConns.take(g.logf) {
				t.Fatalf("connection %d of %d was refused", i+1, maxDoHConns)
			}
		}
	}
	refuse := func() {
		t.Helper()
		if g.dohConns.take(g.logf) {
			t.Fatal("a connection over the limit was granted")
		}
	}
	fill()
	refuse()
	if n := lines(); n != 1 {
		t.Fatalf("the first refusal brought the lines to %d, want 1", n)
	}
	clock.advance(thirty)
	refuse()
	if n := lines(); n != 1 {
		t.Fatalf("a refusal of the burst that is already latched brought the lines to %d, want 1", n)
	}
	for range maxDoHConns {
		g.dohConns.release()
	}
	fill()
	refuse()
	if n := lines(); n != 2 {
		t.Fatalf("the next burst, 30s after the line and not after the later refusal, brought the lines to %d, want 2", n)
	}
}

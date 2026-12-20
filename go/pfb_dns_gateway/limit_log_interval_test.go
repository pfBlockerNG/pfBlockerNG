package main

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

// The floor of a limit's line is limitLogInterval exactly: a burst just inside the interval after the last line is not
// logged, one at its end is, and the interval then starts again from that line.
func TestALimitLineFloorEndsExactlyAtTheInterval(t *testing.T) {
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
	clock.advance(limitLogInterval - time.Nanosecond)
	round()
	if n := lines(); n != 1 {
		t.Fatalf("a burst 1 ns inside the interval brought the lines to %d, want 1", n)
	}
	clock.advance(time.Nanosecond)
	round()
	if n := lines(); n != 2 {
		t.Fatalf("a burst at the end of the interval brought the lines to %d, want 2", n)
	}
	clock.advance(limitLogInterval - time.Nanosecond)
	round()
	if n := lines(); n != 2 {
		t.Fatalf("the interval restarts at the second line: a burst 1 ns inside it brought the lines to %d, want 2", n)
	}
}

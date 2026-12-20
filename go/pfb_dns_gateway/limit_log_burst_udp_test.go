package main

import (
	"strings"
	"sync/atomic"
	"testing"
)

// The UDP case of limit_log_burst_test.go: a burst that starts inside the floor of the last line is logged by its first
// dropped query once the floor has passed.
func TestAUDPBurstInsideTheFloorIsLoggedOnceTheFloorHasPassed(t *testing.T) {
	clock := newStepClock()
	r := newRig(t, rigConfig{acl: aclMixed, perAddr: noAddrCap, beforeServe: func(g *gateway) { g.now = clock.read }})
	var gate atomic.Pointer[chan struct{}] // what the decider's queries wait for: one channel per burst
	r.autoAnswer(func(q decidedQuery) []byte {
		<-*gate.Load()
		return echoAnswer(q)
	})
	c := r.udpClient("")
	send := func(id int) {
		if _, err := c.Write(buildQuery(t, uint16(id), "example.", true)); err != nil {
			t.Fatal(err)
		}
	}
	refused := r.udpClient(clientRefused)
	lines := func() int { return strings.Count(r.logs.joined(), "UDP queries in flight") }
	over := maxUDPInflight
	dropOne := func() {
		t.Helper()
		over++
		send(over)
		// A refused client is answered by the read loop itself: once its REFUSED arrives, the datagram above (read
		// earlier, in order) has been judged.
		udpJudged(t, refused)
	}
	burst := func() chan struct{} {
		t.Helper()
		hold := make(chan struct{})
		gate.Store(&hold)
		for batch := 0; batch < maxUDPInflight; batch += 8 { // paced, so the kernel's socket buffer never drops one
			for i := 1; i <= 8; i++ {
				send(batch + i)
			}
			for range 8 {
				r.nextQuery()
			}
		}
		dropOne()
		return hold
	}
	drain := func(hold chan struct{}) {
		t.Helper()
		close(hold)
		eventually(t, "the burst to drain", func() bool { return r.g.udpInflight.Load() == 0 && !r.g.udpOverload.Load() })
	}

	drain(burst())
	clock.advance(burstGap)
	holdB := burst()
	if n := lines(); n != 1 {
		t.Fatalf("burst B 10 s after A's line brought the lines to %d, want 1: the floor holds it back: %s", n, r.logs.joined())
	}
	clock.advance(limitLogInterval - burstGap)
	dropOne()
	if n := lines(); n != 2 {
		t.Fatalf("burst B still dropping once the floor has passed brought the lines to %d, want 2: %s", n, r.logs.joined())
	}
	r.requireNoOtherQuery()
	drain(holdB)
}

package main

import (
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// A limit's log line says once that clients are being turned away. Clients that fill a limit and let it drain again, round
// after round, must not get a line per round into a log nothing rotates: each line is logged at most once per interval of
// the gateway's clock, and a burst after the interval is logged again.

// stepClock is a gateway clock that moves only when the test moves it; safe for the serving goroutines to read.
type stepClock struct {
	mu  sync.Mutex
	now time.Time
}

func newStepClock() *stepClock { return &stepClock{now: time.Unix(1_000_000, 0)} }

func (c *stepClock) read() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *stepClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// Scenario: one address fills its share of a budget, has one more refused, and lets everything go, 50 times.
// Given the gateway's clock standing still, then one line in all; once an hour has passed, the next round logs again.
func TestAnAddressThatDrainsCannotReArmItsLimitLineWithinTheInterval(t *testing.T) {
	logs := &capturedLog{}
	g := newGateway(nil, nil, nil, time.Second, logs.logf)
	clock := newStepClock()
	g.now = clock.read
	a := netip.MustParseAddr("192.0.2.7")
	for _, limit := range []struct {
		what string
		l    *addrLimit
	}{
		{"UDP queries", &g.udpAddrs}, {"DoH and DoQ queries", &g.muxAddrs}, {"TCP and DoT connections", &g.tcpAddrs},
		{"DoH connections", &g.dohAddrs}, {"DoQ connections", &g.doqAddrs},
	} {
		round := func() {
			t.Helper()
			if !limit.l.take(a, 1, limit.what, g.logf) {
				t.Fatalf("%s: the address's first slot was refused", limit.what)
			}
			if limit.l.take(a, 1, limit.what, g.logf) {
				t.Fatalf("%s: a second slot over a share of 1 was granted", limit.what)
			}
			limit.l.release(a)
		}
		lines := func() int { return strings.Count(logs.joined(), "client address limit of 1 "+limit.what) }
		for range 50 {
			round()
		}
		if n := lines(); n != 1 {
			t.Fatalf("%s: 50 fill-and-drain rounds on a still clock logged %d lines, want 1: %s", limit.what, n, logs.joined())
		}
		clock.advance(time.Hour)
		round()
		if n := lines(); n != 2 {
			t.Fatalf("%s: a round an hour later brought the lines to %d, want 2: the line is floored, not muted", limit.what, n)
		}
	}
}

// Scenario: the clients of DoH (then DoQ) fill the transport's connection limit, have one more refused, and close
// everything, 50 times. Given a still clock, then one line per transport; an hour later the next round logs again.
func TestClientsThatDrainCannotReArmAConnectionLimitLineWithinTheInterval(t *testing.T) {
	logs := &capturedLog{}
	g := newGateway(nil, nil, nil, time.Second, logs.logf)
	clock := newStepClock()
	g.now = clock.read
	for _, limit := range []struct {
		what string
		l    *connLimit
		max  int
	}{{"DoH", g.dohConns, maxDoHConns}, {"DoQ", g.doqConns, maxDoQConns}} {
		round := func() {
			t.Helper()
			for i := range limit.max {
				if !limit.l.take(g.logf) {
					t.Fatalf("%s: connection %d of %d was refused", limit.what, i+1, limit.max)
				}
			}
			if limit.l.take(g.logf) {
				t.Fatalf("%s: a connection over the limit of %d was granted", limit.what, limit.max)
			}
			for range limit.max {
				limit.l.release()
			}
		}
		lines := func() int { return strings.Count(logs.joined(), limit.what+" client limit") }
		for range 50 {
			round()
		}
		if n := lines(); n != 1 {
			t.Fatalf("%s: 50 fill-and-drain rounds on a still clock logged %d lines, want 1: %s", limit.what, n, logs.joined())
		}
		clock.advance(time.Hour)
		round()
		if n := lines(); n != 2 {
			t.Fatalf("%s: a round an hour later brought the lines to %d, want 2: the line is floored, not muted", limit.what, n)
		}
	}
}

// Scenario: TCP clients fill the global connection limit, have one more closed at accept, and close everything; twice
// on a still clock, then once more an hour later. Then: one line for the first two bursts, a second for the third.
func TestTCPClientsThatDrainCannotReArmTheLimitLineWithinTheInterval(t *testing.T) {
	clock := newStepClock()
	r := newRig(t, rigConfig{acl: aclMixed, perAddr: noAddrCap, beforeServe: func(g *gateway) { g.now = clock.read }})
	r.autoAnswer(echoAnswer)
	lines := func() int { return strings.Count(r.logs.joined(), "TCP client limit") }
	burst := func(n int, want int) {
		t.Helper()
		conns := make([]net.Conn, maxTCPConns)
		for i := range conns {
			conns[i] = r.tcpClient("")
		}
		requireTCPClosed(t, r.tcpClient("")) // accepted in order: once this one is shut, the first 128 hold their slots
		if got := lines(); got != want {
			t.Fatalf("burst %d: %d limit lines in all, want %d: %s", n, got, want, r.logs.joined())
		}
		for _, c := range conns {
			_ = c.Close()
		}
		eventually(t, "every connection to drain", func() bool { return r.g.tcpConns.Load() == 0 && !r.g.tcpOverload.Load() })
	}
	burst(1, 1)
	burst(2, 1)
	clock.advance(time.Hour)
	burst(3, 2)
}

package main

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func holdShare(t *testing.T, l *addrShares, a netip.Addr) (release []func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), watchdog)
	defer cancel()
	for i := range maxUpstreamTCPPerAddr {
		r, ok := l.take(ctx, a)
		if !ok {
			t.Fatalf("place %d of %d was not given", i+1, maxUpstreamTCPPerAddr)
		}
		release = append(release, r)
	}
	return release
}

// A query that ends while it waits for a place takes none, and an address that holds and waits for nothing leaves nothing
// behind.
func TestAnAddressOverItsShareTakesNothingWhenItsQueryEndsAndIsForgottenWhenIdle(t *testing.T) {
	var l addrShares
	client := netip.MustParseAddr("10.5.1.1")
	release := holdShare(t, &l, client)
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	if _, ok := l.take(ended, client); ok {
		t.Fatalf("an address got a place over the %d it holds", maxUpstreamTCPPerAddr)
	}
	for _, r := range release {
		r()
	}
	if n := len(l.addrs); n != 0 {
		t.Fatalf("%d addresses remembered with nothing held, want 0", n)
	}
	for _, r := range holdShare(t, &l, client) { // the whole share again: the ended query kept none of it
		r()
	}
}

// waitsForAPlace is whether an exchange of this process waits for its address to have a place.
func waitsForAPlace() bool { return waitingIn("(*addrShares).take(", "(*upstream).exchangeTCP(") }

// A large answer waits for a place, and one that gets none within the timeout is no reply, as one Unbound does not send,
// and opens nothing.
func TestALargeAnswerWithoutAPlaceWithinTheTimeoutIsNoReply(t *testing.T) {
	f := newFakeUpstream(t, truncatedOverUDP())
	u := newUpstream(f.addr, time.Second)
	src, dst := ap("203.0.113.5:40000"), ap("198.51.100.1:53")
	release := holdShare(t, &u.tcpShares, src.Addr())
	query := buildQuery(t, 1, "big.example.", true)
	waiting := inBackground(func() []byte { return u.exchangeUDPThenTCP(context.Background(), src, dst, query) })
	eventually(t, "the large answer to wait for a place", waitsForAPlace)
	if got := exchange(t, waiting); got != nil {
		t.Fatalf("got %x with no place free, want no reply", got)
	}
	if conns, _ := f.counts(); conns != 0 {
		t.Fatalf("%d upstream TCP connections opened with no place free, want 0", conns)
	}
	release[0]()
	if got := u.exchangeUDPThenTCP(context.Background(), src, dst, query); got == nil {
		t.Fatal("no reply with a place free")
	}
}

// The wait for a place is part of the exchange's timeout, not added to it: the decider gives up on a query after two
// timeouts, one for UDP and one for TCP, and a connection held past that is of no use to anyone. So of two exchanges
// Unbound never answers, the one that waited for its place ends first, though the other was asked first.
func TestTheWaitForAPlaceIsPartOfTheTimeout(t *testing.T) {
	f := newFakeUpstream(t, silent())
	u := newUpstream(f.addr, 2*time.Second)
	dst := ap("198.51.100.1:53")
	release := holdShare(t, &u.tcpShares, ap("203.0.113.5:40000").Addr())
	ended := make(chan string, 2)
	ask := func(name, src string) {
		go func() {
			u.exchangeTCP(context.Background(), ap(src), dst, buildQuery(t, 1, "silent.example.", true))
			ended <- name
		}()
	}
	ask("the one that waited", "203.0.113.5:40000")
	eventually(t, "the exchange to wait for a place", waitsForAPlace)
	time.Sleep(u.timeout / 2) // it waits for three quarters of its timeout; the other is asked before it gets its place
	ask("the other", "203.0.113.6:40000")
	f.next()
	time.Sleep(u.timeout / 4)
	release[0]()
	select {
	case first := <-ended:
		if first != "the one that waited" {
			t.Fatalf("%s ended first, want the one that waited: its wait was added to its timeout", first)
		}
	case <-time.After(watchdog):
		t.Fatal("STUCK/ENVIRONMENT: no exchange ended")
	}
}

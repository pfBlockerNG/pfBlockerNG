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
	if _, ok := l.take(ended, netip.MustParseAddr("::ffff:10.5.1.1")); ok {
		t.Fatalf("the IPv4-mapped spelling of an address got a place over the %d it holds", maxUpstreamTCPPerAddr)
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

// A large answer that gets no place within the timeout is no reply, as one Unbound does not send, and opens nothing.
func TestALargeAnswerWithoutAPlaceWithinTheTimeoutIsNoReply(t *testing.T) {
	f := newFakeUpstream(t, truncatedOverUDP())
	u := newUpstream(f.addr, 300*time.Millisecond)
	src, dst := ap("203.0.113.5:40000"), ap("198.51.100.1:53")
	release := holdShare(t, &u.tcpShares, src.Addr())
	query := buildQuery(t, 1, "big.example.", true)
	ctx, cancel := context.WithTimeout(context.Background(), watchdog)
	defer cancel()
	if got := u.exchangeUDPThenTCP(ctx, src, dst, query); got != nil {
		t.Fatalf("got %x with no place free, want no reply", got)
	}
	if ctx.Err() != nil {
		t.Fatal("STUCK/ENVIRONMENT: the wait for a place went on past the timeout")
	}
	if conns, _ := f.counts(); conns != 0 {
		t.Fatalf("%d upstream TCP connections opened with no place free, want 0", conns)
	}
	release[0]()
	if got := u.exchangeUDPThenTCP(context.Background(), src, dst, query); got == nil {
		t.Fatal("no reply with a place free")
	}
}

package main

import (
	"bytes"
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

// slowOverTCP truncates every answer over UDP and takes d for each over TCP.
func slowOverTCP(d time.Duration) upstreamOption {
	return answering(func(q seenQuery) [][]byte {
		reply := echoWithQR(q)[0]
		if !q.tcp {
			reply[2] |= 0x02
			return [][]byte{reply}
		}
		time.Sleep(d)
		return [][]byte{append(reply, "full-answer"...)}
	})
}

// answerAfterWaiting is the reply to a large answer that waits for its place for that long, from an Unbound that takes
// answer over TCP.
func answerAfterWaiting(t *testing.T, timeout, wait, answer time.Duration) (reply []byte, conns int) {
	t.Helper()
	f := newFakeUpstream(t, slowOverTCP(answer))
	u := newUpstream(f.addr, timeout)
	src, dst := ap("203.0.113.5:40000"), ap("198.51.100.1:53")
	release := holdShare(t, &u.tcpShares, src.Addr())
	waiting := inBackground(func() []byte {
		return u.exchangeUDPThenTCP(context.Background(), src, dst, buildQuery(t, 1, "slow.example.", true))
	})
	eventually(t, "the large answer to wait for a place", waitsForAPlace)
	time.Sleep(wait) // the address's other answers take this long
	release[0]()
	reply = exchange(t, waiting)
	conns, _ = f.counts()
	return reply, conns
}

// A large answer that gets its place late still has a whole timeout to arrive in, as long as that ends within the two the
// decider waits for: one for UDP, which took next to nothing, and one for TCP.
func TestALargeAnswerThatWaitedForItsPlaceStillHasItsWholeTimeout(t *testing.T) {
	const timeout = 2 * time.Second
	if got, _ := answerAfterWaiting(t, timeout, timeout*3/4, timeout/2); !bytes.HasSuffix(got, []byte("full-answer")) {
		t.Fatalf("got %x, want the whole answer", got)
	}
}

// After two timeouts the decider has given up, so a query ends then also when it got its place only during the second.
func TestALargeAnswerEndsAfterTwoTimeoutsHoweverLateItGotItsPlace(t *testing.T) {
	const timeout = 2 * time.Second
	got, conns := answerAfterWaiting(t, timeout, timeout*3/2, timeout*3/4)
	if got != nil {
		t.Fatalf("got %x more than two timeouts after the query, want no reply", got)
	}
	if conns != 1 {
		t.Fatalf("%d upstream TCP connections, want 1: the query got a place and asked", conns)
	}
}

package dns

import (
	"net"
	"net/netip"
	"strings"
	"testing"
)

// A peer the ACL denies is turned away before it asks for a connection slot, so it never reaches the connection limit:
// at a full limit it is refused without the limit's log line, which the next allowed peer over the limit then writes.
// A denied peer that took a slot and gave it back at once would leave the count at zero, so the count alone cannot
// tell; the line at a full limit can.
func TestADeniedPeerAtAFullConnectionLimitNeverReachesIt(t *testing.T) {
	t.Run("doh", func(t *testing.T) {
		r, _, addr := newDoHRig(t)
		r.autoAnswer(echoAnswer)
		lines := func() int { return strings.Count(r.logs.joined(), "DoH client limit") }
		for range maxDoHConns {
			dialRawFrom(t, addr.String(), otherClient)
		}
		requireTCPClosed(t, dialRawFrom(t, addr.String(), clientDenied)) // accepted in order: the 128 before it hold their slots
		if n := lines(); n != 0 {
			t.Fatalf("a denied peer at the full DoH limit was logged against it (%d lines): %s", n, r.logs.joined())
		}
		requireTCPClosed(t, dialRawFrom(t, addr.String(), otherClient))
		if n := lines(); n != 1 {
			t.Fatalf("an allowed peer over the full DoH limit brought the lines to %d, want 1: %s", n, r.logs.joined())
		}
	})
	t.Run("doq", func(t *testing.T) {
		r, m, addr := newDoQRig(t, rigConfig{})
		r.autoAnswer(echoAnswer)
		lines := func() int { return strings.Count(r.logs.joined(), "DoQ client limit") }
		for range maxDoQConns {
			dialDoQ(t, addr, m, "")
		}
		requireDoQRefusedBeforeTheHandshake(t, addr, m, clientDenied)
		if n := lines(); n != 0 {
			t.Fatalf("a denied peer at the full DoQ limit was logged against it (%d lines): %s", n, r.logs.joined())
		}
		requireDoQRefusedBeforeTheHandshake(t, addr, m, "")
		if n := lines(); n != 1 {
			t.Fatalf("an allowed peer over the full DoQ limit brought the lines to %d, want 1: %s", n, r.logs.joined())
		}
	})
}

// A DoH connection gives its slot back once however often it is closed: net/http may close one both when the server
// shuts down and when its own serve loop ends, and a second release would let the limit admit one more than it holds.
func TestADoHConnectionClosedTwiceGivesItsSlotBackOnce(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	limit := newConnLimit("DoH", 2)
	l := &limitedListener{Listener: ln, limit: limit, trusted: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, logf: t.Logf}
	for range 2 {
		dialRawFrom(t, ln.Addr().String(), clientAllowed)
	}
	first, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = first.Close() })
	second, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = second.Close() })
	_ = first.Close()
	_ = first.Close()
	if n := limit.n.Load(); n != 1 {
		t.Fatalf("%d DoH slots held after one of two connections was closed twice, want 1", n)
	}
}

package main

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// TestDoQCountsAConnectionAtTheAddressItMovedTo: a DoQ connection whose client changes address is counted against the
// share of the address it is on now, as the ACL and the decider already see it (issue #5280). The address it left takes a
// new connection, the address it moved to takes none over its share, and the connection gives back the count of the
// address it closes at.
func TestDoQCountsAConnectionAtTheAddressItMovedTo(t *testing.T) {
	t.Setenv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING", "true") // the rebinding socket is not a *net.UDPConn
	r, m, addr := newDoQRig(t, rigConfig{perAddr: 1})
	r.autoAnswer(echoAnswer)
	pc := listenRebinding(t, clientAllowed)
	moved := dialDoQPacket(t, addr, m, pc)
	if _, err := doqRound(t, moved, doqQuery(t, "before.example.")); err != nil {
		t.Fatalf("query before the address change: %v", err)
	}
	if q := r.nextQuery(); q.ip != clientAllowed {
		t.Fatalf("the first query was screened as %s, want %s", q.ip, clientAllowed)
	}

	moveDoQ(t, r, moved, pc, otherClient)

	// The address the connection left has nothing open: its share is free for a new connection.
	admitDoQFrom(t, addr, m, clientAllowed, "the only connection left")
	if a, o := doqHeld(r.g, clientAllowed), doqHeld(r.g, otherClient); a != 1 || o != 1 {
		t.Fatalf("held: %s=%d %s=%d, want 1 each (the new connection, the moved one)", clientAllowed, a, otherClient, o)
	}

	// The address the connection moved to holds its whole share: a new connection from there is refused.
	refuseDoQFrom(t, addr, m, otherClient, "holds the moved connection")

	// Closing the moved connection gives back the count where it was, and leaves the new one's.
	_ = moved.conn.CloseWithError(0, "done")
	eventually(t, "the moved connection to give back its count at "+otherClient, func() bool {
		return doqHeld(r.g, otherClient) == 0 && doqHeld(r.g, clientAllowed) == 1
	})
}

// TestDoQCountsAConnectionThatMovesOntoAFullAddressThere: a connection that moves onto an address already at its share
// stays open and is counted there, over the share; the address it left keeps the count of the connection still on it.
func TestDoQCountsAConnectionThatMovesOntoAFullAddressThere(t *testing.T) {
	t.Setenv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING", "true") // the rebinding socket is not a *net.UDPConn
	r, m, addr := newDoQRig(t, rigConfig{perAddr: 2})
	r.autoAnswer(echoAnswer)
	pc := listenRebinding(t, clientAllowed)
	moved := dialDoQPacket(t, addr, m, pc)
	if _, err := doqRound(t, moved, doqQuery(t, "before.example.")); err != nil {
		t.Fatalf("query before the address change: %v", err)
	}
	r.nextQuery()
	stays := dialDoQ(t, addr, m, clientAllowed)
	stays.query(doqQuery(t, "stays.example."))
	r.nextQuery()
	for range 2 {
		dialDoQ(t, addr, m, otherClient).query(doqQuery(t, "full.example."))
		r.nextQuery()
	}

	moveDoQ(t, r, moved, pc, otherClient)

	// The address left holds one connection: one more is admitted, and it then counts two.
	admitDoQFrom(t, addr, m, clientAllowed, "one connection left")
	if a, o := doqHeld(r.g, clientAllowed), doqHeld(r.g, otherClient); a != 2 || o != 3 {
		t.Fatalf("held: %s=%d %s=%d, want 2 (the one that stayed, the new one) and 3 (two, and the moved one)", clientAllowed, a, otherClient, o)
	}
	// The moved connection is not closed for being over the share, and its address takes no new one.
	if _, err := doqRound(t, moved, doqQuery(t, "still.example.")); err != nil {
		t.Fatalf("the moved connection, over its new address's share: %v; want it answered", err)
	}
	r.nextQuery()
	refuseDoQFrom(t, addr, m, otherClient, "is over its share")
}

// moveDoQ rebinds c's socket to ip and asks until a query is screened there: quic-go switches RemoteAddr after the
// packet that validated the new path.
func moveDoQ(t *testing.T, r *rig, c *doqClient, pc *rebindingConn, ip string) {
	t.Helper()
	pc.bind(ip)
	deadline := time.Now().Add(watchdog)
	for {
		if _, err := doqRound(t, c, doqQuery(t, "moved.example.")); err != nil {
			t.Fatalf("query after the address change: %v", err)
		}
		if q := r.nextQuery(); q.ip == ip {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("STUCK/ENVIRONMENT: no query was screened as %s after the address change", ip)
		}
	}
}

func admitDoQFrom(t *testing.T, addr netip.AddrPort, m tlsMaterial, ip, why string) {
	t.Helper()
	conn, err := tryDialDoQ(t, addr, doqConfig(m), ip)
	if err != nil {
		t.Fatalf("dial from %s, which %s: %v; want it admitted", ip, why, err)
	}
	t.Cleanup(func() { _ = conn.CloseWithError(0, "test over") })
	if got := (&doqClient{t: t, conn: conn}).query(doqQuery(t, "back.example.")); len(got) < 2 {
		t.Fatalf("the new connection from %s: reply %x", ip, got)
	}
}

func refuseDoQFrom(t *testing.T, addr netip.AddrPort, m tlsMaterial, ip, why string) {
	t.Helper()
	conn, err := tryDialDoQ(t, addr, doqConfig(m), ip)
	var te *quic.TransportError
	if !errors.As(err, &te) || !te.Remote || te.ErrorCode != rfcQUICConnectionRefused {
		if conn != nil {
			_ = conn.CloseWithError(0, "test over")
		}
		t.Fatalf("dial from %s, which %s: connection=%v err=%v, want CONNECTION_REFUSED", ip, why, conn != nil, err)
	}
}

// TestADoQShareGivenBackIsNotMovedAgain: followDoQMoves works on a snapshot of the open shares, so it can reach one whose
// connection has just closed. Once its count is given back, a follow must neither move it nor count it anywhere.
func TestADoQShareGivenBackIsNotMovedAgain(t *testing.T) {
	left, now := netip.MustParseAddr(clientAllowed), netip.MustParseAddr(otherClient)
	var l addrLimit
	if !l.take(left, 1, "DoQ connections", t.Logf) {
		t.Fatal("the first take was refused")
	}
	s := &doqShare{addr: left, remote: func() netip.Addr { return now }}
	s.release(&l)
	s.follow(&l)
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.held) != 0 {
		t.Fatalf("held after the release and a later follow: %v, want nothing", l.held)
	}
}

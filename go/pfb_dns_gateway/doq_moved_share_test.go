package main

import (
	"errors"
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

	// quic-go switches RemoteAddr after the packet that validated the new path: ask until a query is screened there.
	pc.bind(otherClient)
	deadline := time.Now().Add(watchdog)
	for {
		if _, err := doqRound(t, moved, doqQuery(t, "moved.example.")); err != nil {
			t.Fatalf("query after the address change: %v", err)
		}
		if q := r.nextQuery(); q.ip == otherClient {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no query was screened as %s after the address change", otherClient)
		}
	}

	// The address the connection left has nothing open: its share is free for a new connection.
	conn, err := tryDialDoQ(t, addr, doqConfig(m), clientAllowed)
	if err != nil {
		t.Fatalf("dial from %s, which the only connection left: %v; want it admitted", clientAllowed, err)
	}
	t.Cleanup(func() { _ = conn.CloseWithError(0, "test over") })
	if got := (&doqClient{t: t, conn: conn}).query(doqQuery(t, "back.example.")); len(got) < 2 {
		t.Fatalf("the new connection from %s: reply %x", clientAllowed, got)
	}
	if a, o := doqHeld(r.g, clientAllowed), doqHeld(r.g, otherClient); a != 1 || o != 1 {
		t.Fatalf("held: %s=%d %s=%d, want 1 each (the new connection, the moved one)", clientAllowed, a, otherClient, o)
	}

	// The address the connection moved to holds its whole share: a new connection from there is refused.
	refused, err := tryDialDoQ(t, addr, doqConfig(m), otherClient)
	var te *quic.TransportError
	if !errors.As(err, &te) || !te.Remote || te.ErrorCode != rfcQUICConnectionRefused {
		if refused != nil {
			_ = refused.CloseWithError(0, "test over")
		}
		t.Fatalf("dial from %s, which holds the moved connection: connection=%v err=%v, want CONNECTION_REFUSED", otherClient, refused != nil, err)
	}

	// Closing the moved connection gives back the count where it was, and leaves the new one's.
	_ = moved.conn.CloseWithError(0, "done")
	eventually(t, "the moved connection to give back its count at "+otherClient, func() bool {
		return doqHeld(r.g, otherClient) == 0 && doqHeld(r.g, clientAllowed) == 1
	})
}

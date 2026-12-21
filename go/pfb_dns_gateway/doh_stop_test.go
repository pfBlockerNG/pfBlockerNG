package main

import (
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// clientsListed is how many connections stop() would cut at the TCP level after its first wait.
func clientsListed(g *gateway) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.clients)
}

// Nothing stop() runs before its bounded waits may be held up by a peer, so every connection whose close can wait for
// its client belongs in the set stop() cuts at the TCP level (g.clients), as TCP's and DoT's do. A DoH connection's
// close sends a TLS close_notify, which waits for the client to take it, so an open DoH connection is listed too, and
// leaves the list when it closes: what is listed is only what is open.
func TestAnOpenDoHConnectionIsAmongTheConnectionsStopCutsAtTheTCPLevel(t *testing.T) {
	for _, proto := range []struct {
		name string
		h2   bool
	}{{"http1", false}, {"h2", true}} {
		t.Run(proto.name, func(t *testing.T) {
			r := newRig(t, rigConfig{acl: aclMixed})
			r.autoAnswer(echoAnswer)
			m := newTLSMaterial(t)
			addr := r.serveDoH(m)
			c := newDoHClient(t, addr, m, dohOptions{source: clientAllowed, h2: proto.h2})

			resp, _ := c.do(c.get(dnsParam(buildQuery(t, 0, "listed.example.", true))))
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("the query was answered %d, want %d: the connection is not serving", resp.StatusCode, http.StatusOK)
			}
			if n := clientsListed(r.g); n != 1 {
				t.Fatalf("%d connections are listed for stop() to cut at the TCP level, want the one open DoH connection: a stop would wait for its TLS close", n)
			}

			c.http.CloseIdleConnections()
			eventually(t, "the closed DoH connection to leave the list of connections stop() cuts", func() bool {
				return clientsListed(r.g) == 0
			})
		})
	}
}

// A DoH connection accepted while the gateway is stopping is closed and holds nothing: its slot and its address's
// share go back, as they do for one the ACL denies at accept.
func TestADoHConnectionAcceptedWhileTheGatewayStopsHoldsNoSlot(t *testing.T) {
	r := newRig(t, rigConfig{acl: aclMixed})
	m := newTLSMaterial(t)
	addr := r.serveDoH(m)
	held := r.g.dohConns.n.Load()

	r.g.cancel() // the gateway is stopping, but its listener still accepts: the race accept() must handle
	d := net.Dialer{Timeout: watchdog, LocalAddr: &net.TCPAddr{IP: net.ParseIP(clientAllowed)}}
	conn, err := d.Dial(ipFamily("tcp", addr), addr.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	// The close is the barrier: the slot and the share go back before the connection is closed, so once the client
	// reads the end of the stream both are already free.
	_ = conn.SetReadDeadline(time.Now().Add(watchdog))
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("reading the connection accepted while the gateway stops gave %v, want %v: it was not closed", err, io.EOF)
	}
	if n, share := r.g.dohConns.n.Load(), dohHeld(r.g, clientAllowed); n != held || share != 0 {
		t.Fatalf("the closed connection holds %d of the DoH slots (%d before it) and %d of its address's share, want %d and 0", n, held, share, held)
	}
}

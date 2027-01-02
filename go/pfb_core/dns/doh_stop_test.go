package dns

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// clientsListed is how many connections stop() would cut at the TCP level after its first wait.
func clientsListed(g *gateway) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.clients)
}

// listedRaw reports whether every listed connection is a raw TCP connection, which stop() can close under g.mu.
func listedRaw(g *gateway) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	for conn := range g.clients {
		if _, ok := conn.(*net.TCPConn); !ok {
			return false
		}
	}
	return true
}

// Nothing stop() runs before its bounded waits may be held up by a peer, so every connection whose close can wait for
// its client belongs in the set stop() cuts at the TCP level (g.clients), as TCP's and DoT's do. A DoH connection's
// close sends a TLS close_notify, which waits for the client to take it, so an open DoH connection is listed too, and
// leaves the list when it closes: what is listed is only what is open.
func TestAnOpenDoHConnectionIsAmongTheConnectionsStopCutsAtTheTCPLevel(t *testing.T) {
	for _, tc := range []struct {
		name    string
		h2      bool
		trusted bool
	}{{"http1", false, false}, {"h2", true, false}, {"trusted", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, rigConfig{acl: aclMixed})
			r.autoAnswer(echoAnswer)
			m := newTLSMaterial(t)
			var addr netip.AddrPort
			if tc.trusted {
				addr = r.serveDoH(m, clientAllowed)
			} else {
				addr = r.serveDoH(m)
			}
			c := newDoHClient(t, addr, m, dohOptions{source: clientAllowed, h2: tc.h2})

			resp, _ := c.do(c.get(dnsParam(buildQuery(t, 0, "listed.example.", true))))
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("the query was answered %d, want %d: the connection is not serving", resp.StatusCode, http.StatusOK)
			}
			if n := clientsListed(r.g); n != 1 {
				t.Fatalf("%d connections are listed for stop() to cut at the TCP level, want the one open DoH connection: a stop would wait for its TLS close", n)
			}
			if !listedRaw(r.g) {
				t.Fatal("the listed DoH connection is not the raw TCP connection: cutting it would take the lock stop() holds while it cuts")
			}

			c.http.CloseIdleConnections()
			eventually(t, "the closed DoH connection to leave the list of connections stop() cuts", func() bool {
				return clientsListed(r.g) == 0
			})
		})
	}
}

// A DoH connection accepted while the gateway is stopping is closed and holds no slot, as one the ACL denies at
// accept does.
func TestADoHConnectionAcceptedWhileTheGatewayStopsHoldsNoSlot(t *testing.T) {
	r := newRig(t, rigConfig{acl: aclMixed})
	m := newTLSMaterial(t)
	// An hour for the handshake and the request headers: the server's own limit must not be what ends this connection
	// inside the test's wait, so only the close at accept can.
	r.g.handshake = time.Hour
	addr := r.serveDoH(m)
	held := r.g.dohConns.n.Load()

	r.g.cancel() // the gateway is stopping, but its listener still accepts: the race accept() must handle
	d := net.Dialer{Timeout: watchdog, LocalAddr: &net.TCPAddr{IP: net.ParseIP(clientAllowed)}}
	conn, err := d.Dial(ipFamily("tcp", addr), addr.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	// The close is the barrier: the slot goes back before the connection is closed, so once the client reads the end of
	// the stream it is already free.
	_ = conn.SetReadDeadline(time.Now().Add(watchdog))
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("reading the connection accepted while the gateway stops gave %v, want %v: it was not closed", err, io.EOF)
	}
	if n := r.g.dohConns.n.Load(); n != held {
		t.Fatalf("the closed connection holds %d of the DoH slots (%d before it), want %d", n, held, held)
	}
}

// stop() stays within its bounds only if nothing it runs before its two waits can be held up by a client. So by the
// time it reaches those waits, an open DoH connection must still be in the set it cuts at the TCP level: its closer
// must not have ended the connection itself. A closer registered before DoH's holds g.mu, and one registered after it
// reads the set and lets go, so a connection that closes on its own meanwhile cannot leave the set before it is read.
// A DoH closer that ends the connection itself waits for g.mu to do so: the lock is then let go after half the
// watchdog, so that closer finishes and the test fails on what it left.
func TestWhenStopReachesItsWaitsAnOpenDoHConnectionIsOneItCanCut(t *testing.T) {
	r := newRig(t, rigConfig{acl: aclMixed})
	r.autoAnswer(echoAnswer)
	m := newTLSMaterial(t)
	var letGo sync.Once
	read := make(chan struct{})
	r.g.closeOnStop(func() {
		r.g.mu.Lock()
		go func() {
			select {
			case <-read:
			case <-time.After(watchdog / 2):
				letGo.Do(r.g.mu.Unlock)
			}
		}()
	})
	addr := r.serveDoH(m)
	c := newDoHClient(t, addr, m, dohOptions{source: clientAllowed})
	if resp, _ := c.do(c.get(dnsParam(buildQuery(t, 0, "cut.example.", true)))); resp.StatusCode != http.StatusOK {
		t.Fatalf("the query was answered %d, want %d: the connection is not serving", resp.StatusCode, http.StatusOK)
	}
	listed := -1
	r.g.closeOnStop(func() {
		letGo.Do(func() {
			listed = len(r.g.clients)
			r.g.mu.Unlock()
		})
		close(read)
	})

	done := make(chan struct{})
	go func() { r.g.stop(); close(done) }()
	waitClosed(t, done, "stop to return")

	if listed == -1 {
		t.Fatal("DoH's closer ended the connection itself before stop() reached its waits")
	}
	if listed != 1 {
		t.Fatalf("stop() reached its waits with %d connections to cut, want the one open DoH connection: its closer ended the connection itself", listed)
	}
}

// getOverRawDoH sends one GET over c and reads its answer, leaving the connection open.
func getOverRawDoH(t *testing.T, c *tls.Conn, name string) {
	t.Helper()
	req := "GET " + dnsParam(buildQuery(t, 0, name, true)) + " HTTP/1.1\r\nHost: localhost\r\n\r\n"
	if _, err := c.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	resp, _, err := readHTTPResponse(t, c)
	if err != nil {
		t.Fatalf("no answer to the query: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the query was answered %d, want %d: the connection is not serving", resp.StatusCode, http.StatusOK)
	}
}

// readsTheEnd fails the test unless the client reads the end of the stream: the server closed the connection.
func readsTheEnd(t *testing.T, c *tls.Conn, after string) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(watchdog))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("reading the open DoH connection %s gave %v, want %v: it was left open", after, err, io.EOF)
	}
}

// A stop ends the DoH connections a client keeps open, before it returns: nothing it served is left to its idle limit.
func TestAStopEndsAnOpenDoHConnectionBeforeItReturns(t *testing.T) {
	r := newRig(t, rigConfig{acl: aclMixed})
	r.autoAnswer(echoAnswer)
	if r.g.tcpIdle <= watchdog {
		t.Fatalf("the gateway's idle limit %v must outlast the wait for the close %v", r.g.tcpIdle, watchdog)
	}
	m := newTLSMaterial(t)
	c := rawDoH(t, r.serveDoH(m), m, nil)
	getOverRawDoH(t, c, "stopped.example.")

	done := make(chan struct{})
	go func() { r.g.stop(); close(done) }()
	waitClosed(t, done, "stop to return")

	if n := clientsListed(r.g); n != 0 {
		t.Fatalf("stop() returned with %d DoH connections still open, want 0", n)
	}
	readsTheEnd(t, c, "after stop() returned")
}

// Removing a DoH listener ends the connections it accepted, not only the listener: they are not left to their idle limit.
func TestRemovingADoHListenerEndsItsOpenConnections(t *testing.T) {
	r := newRig(t, rigConfig{acl: aclMixed})
	r.autoAnswer(echoAnswer)
	if r.g.tcpIdle <= watchdog {
		t.Fatalf("the gateway's idle limit %v must outlast the wait for the close %v", r.g.tcpIdle, watchdog)
	}
	m := newTLSMaterial(t)
	ln, err := bindTCP("127.0.0.1", 0)
	if err != nil {
		t.Fatal(err)
	}
	closeNow := r.g.serveDoH(ln, m.certs.doh(), nil)
	c := rawDoH(t, ln.Addr().(*net.TCPAddr).AddrPort(), m, nil)
	getOverRawDoH(t, c, "removed.example.")

	closeNow()
	readsTheEnd(t, c, "after its listener was removed")
	eventually(t, "the closed DoH connection to leave the list of connections stop() cuts", func() bool {
		return clientsListed(r.g) == 0
	})
}

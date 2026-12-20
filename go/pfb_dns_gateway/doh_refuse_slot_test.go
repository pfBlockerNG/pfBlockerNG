package main

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"
)

// An HTTP/1.1 POST refused on its headers gives back its DoH connection slot and its address's connection share though
// its client keeps the socket open and never sends the rest of the body: the gateway closes the connection itself after
// the bounded drain, instead of waiting for the client to hang up.
func TestDoHRefusalOfAnHTTP1POSTReleasesItsSlotWhileTheClientKeepsTheSocketOpen(t *testing.T) {
	const share = 2
	for _, tc := range []struct {
		name   string
		path   string
		before func(t *testing.T, c *dohClient)
		status int
	}{
		{name: "not the DoH path", path: "/other", status: http.StatusNotFound},
		{name: "over the address's share", path: dohPath, status: http.StatusServiceUnavailable, before: func(t *testing.T, c *dohClient) {
			for i := range share {
				startPOST(t, c, 100).awaitContinue(t, fmt.Sprintf("POST %d of the address's share of %d", i+1, share))
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, rigConfig{acl: aclMixed, perAddr: share})
			m := newTLSMaterial(t)
			addr := r.serveDoH(m)
			if tc.before != nil {
				tc.before(t, newDoHClient(t, addr, m, dohOptions{source: clientAllowed, h2: true}))
			}
			conns, held := r.g.dohConns.n.Load(), dohHeld(r.g, clientAllowed)

			c := dialDoHHTTP1(t, addr, m, clientAllowed)
			if _, err := fmt.Fprintf(c, "POST %s HTTP/1.1\r\nHost: localhost\r\nContent-Type: %s\r\nContent-Length: 1000\r\n\r\n"+
				"first bytes", tc.path, dohMediaType); err != nil {
				t.Fatal(err)
			}
			_ = c.SetReadDeadline(time.Now().Add(watchdog))
			resp, err := http.ReadResponse(bufio.NewReader(c), nil)
			if err != nil {
				t.Fatalf("no answer to a POST refused on its headers: %v", err)
			}
			if _, err := io.Copy(io.Discard, resp.Body); err != nil {
				t.Fatalf("reading the refusal's body: %v", err)
			}
			if resp.StatusCode != tc.status {
				t.Fatalf("status %d, want %d", resp.StatusCode, tc.status)
			}
			// The client neither reads the end nor closes: only the gateway's own close can release the slot.
			if r.g.tcpIdle <= watchdog {
				t.Fatalf("the gateway's read limit %v must outlast the wait for the release %v", r.g.tcpIdle, watchdog)
			}
			deadline := time.Now().Add(watchdog)
			for r.g.dohConns.n.Load() != conns || dohHeld(r.g, clientAllowed) != held {
				if time.Now().After(deadline) {
					t.Fatalf("%v after the refusal the gateway still holds the connection (%d DoH connections, want %d; %d held "+
						"by %s, want %d) while the client keeps its socket open", watchdog, r.g.dohConns.n.Load(), conns,
						dohHeld(r.g, clientAllowed), clientAllowed, held)
				}
				time.Sleep(time.Millisecond)
			}
			_ = c.Close()
		})
	}
}

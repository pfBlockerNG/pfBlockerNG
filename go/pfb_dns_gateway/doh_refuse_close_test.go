package main

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"
)

// dialDoHHTTP1 is a DoH connection that speaks HTTP/1.1. The listener offers h2 and http/1.1, so the client has to
// name http/1.1; a handshake with no protocol is not answered as HTTP/1.1.
func dialDoHHTTP1(t *testing.T, addr netip.AddrPort, m tlsMaterial, source string) *tls.Conn {
	t.Helper()
	raw, err := (&net.Dialer{Timeout: watchdog, LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}}).Dial("tcp4", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	c := tls.Client(raw, m.clientConfig("http/1.1"))
	_ = c.SetDeadline(time.Now().Add(watchdog))
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Time{})
	if p := c.ConnectionState().NegotiatedProtocol; p != "http/1.1" {
		t.Fatalf("negotiated %q, want http/1.1", p)
	}
	return c
}

// An HTTP/1.1 POST refused on its headers gets its answer at once, though its client sends the body slowly and never asks
// for 100 Continue: the gateway does not first read the rest of the body, and the connection ends with the answer, before
// the client has sent the rest.
func TestDoHRefusalOfAnHTTP1POSTOnItsHeadersIsAnsweredWithoutWaitingForTheBody(t *testing.T) {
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

			c := dialDoHHTTP1(t, addr, m, clientAllowed)
			if _, err := fmt.Fprintf(c, "POST %s HTTP/1.1\r\nHost: localhost\r\nContent-Type: %s\r\nContent-Length: 1000\r\n\r\n"+
				"first bytes", tc.path, dohMediaType); err != nil {
				t.Fatal(err)
			}
			if r.g.tcpIdle <= watchdog {
				t.Fatalf("the gateway's read limit %v must outlast the wait for the answer %v", r.g.tcpIdle, watchdog)
			}
			_ = c.SetReadDeadline(time.Now().Add(watchdog))
			resp, err := http.ReadResponse(bufio.NewReader(c), nil)
			if err != nil {
				t.Fatalf("no answer to a POST refused on its headers while its body is still coming: %v", err)
			}
			if _, err := io.Copy(io.Discard, resp.Body); err != nil {
				t.Fatalf("reading the refusal's body: %v", err)
			}
			if resp.StatusCode != tc.status || !resp.Close {
				t.Fatalf("status %d, connection closing %v; want %d and the connection closed", resp.StatusCode, resp.Close, tc.status)
			}
			// The rest of the body is never sent: the connection must end without it
			_ = c.SetReadDeadline(time.Now().Add(watchdog))
			if n, err := c.Read(make([]byte, 1)); !isClosed(err) {
				t.Fatalf("after the refusal the connection is still up with the body unsent (read %d bytes, err %v): it holds "+
					"its socket and DoH slot until the rest arrives or the read limit", n, err)
			}
			r.requireNoOtherQuery()
		})
	}
}

package dns

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"
)

// An HTTP/1.1 POST refused on its headers gives back its DoH connection slot though its client keeps the socket open and never sends the rest of the body: the gateway closes the connection itself after
// the bounded drain, instead of waiting for the client to hang up.
func TestDoHRefusalOfAnHTTP1POSTReleasesItsSlotWhileTheClientKeepsTheSocketOpen(t *testing.T) {
	for _, tc := range []struct {
		name, path, mediaType string
		status                int
	}{
		{name: "not the DoH path", path: "/other", mediaType: dohMediaType, status: http.StatusNotFound},
		{name: "not a DNS message", path: dohPath, mediaType: "text/plain", status: http.StatusUnsupportedMediaType},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, rigConfig{acl: aclMixed})
			m := newTLSMaterial(t)
			addr := r.serveDoH(m)
			conns := r.g.dohConns.n.Load()

			c := dialDoHHTTP1(t, addr, m, clientAllowed)
			if _, err := fmt.Fprintf(c, "POST %s HTTP/1.1\r\nHost: localhost\r\nContent-Type: %s\r\nContent-Length: 1000\r\n\r\n"+
				"first bytes", tc.path, tc.mediaType); err != nil {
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
			for r.g.dohConns.n.Load() != conns {
				if time.Now().After(deadline) {
					t.Fatalf("%v after the refusal the gateway still holds the connection (%d DoH connections, want %d) while "+
						"the client keeps its socket open", watchdog, r.g.dohConns.n.Load(), conns)
				}
				time.Sleep(time.Millisecond)
			}
			_ = c.Close()
		})
	}
}

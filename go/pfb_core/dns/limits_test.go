package dns

import (
	"net"
	"net/http"
	"strings"
	"testing"
)

// DoH and DoQ have 128 connections each, all of which one address may hold: the 129th DoH connection is refused while
// no DoQ one is open, and a full DoH budget does not shut DoQ out, up to its own 128.
func TestDoHAndDoQHave128ConnectionsEach(t *testing.T) {
	r, m, doqAddr := newDoQRig(t, rigConfig{acl: aclMixed})
	r.autoAnswer(echoAnswer)
	dohAddr := r.serveDoH(m)
	for range 128 {
		conn, err := net.DialTimeout("tcp4", dohAddr.String(), watchdog)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
	}
	over, err := net.DialTimeout("tcp4", dohAddr.String(), watchdog)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = over.Close() })
	requireTCPClosed(t, over) // accepted in order, so the 128 before it are counted
	if n := r.g.dohConns.n.Load(); n != 128 {
		t.Fatalf("%d DoH connections held, want all 128 of the one address", n)
	}
	for range 128 {
		dialDoQ(t, doqAddr, m, "") // fails the test if refused
	}
	requireDoQRefusedBeforeTheHandshake(t, doqAddr, m, "")
}

// requireHeaderCapRefusal sends req, whose headers are over the DoH header cap: HTTP/1.1 gets 431, and an HTTP/2 client
// does not send it at all, because the server's SETTINGS announced the cap.
func requireHeaderCapRefusal(t *testing.T, c *dohClient, req *http.Request) {
	t.Helper()
	resp, err := c.http.Do(req)
	if err != nil {
		if !strings.Contains(err.Error(), "header list larger than peer's advertised limit") {
			t.Fatalf("a request over the header cap failed with %v, want the HTTP/2 header list refusal", err)
		}
		return
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("a request over the header cap got %d, want 431", resp.StatusCode)
	}
}

// A DoH request holds its headers while it waits for a slot, so the server takes at most 16 KiB of them (with Go's
// fixed slack on top); a request with 12 KiB of headers is still answered.
func TestADoHRequestWithMoreThan16KiBOfHeadersIsRefused(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		name := map[bool]string{false: "http1", true: "h2"}[h2]
		t.Run(name, func(t *testing.T) {
			r, m, addr := newDoHRig(t)
			r.autoAnswer(echoAnswer)
			c := newDoHClient(t, addr, m, dohOptions{h2: h2})
			ok := c.get(dnsParam(buildQuery(t, 0, "ok.example.", true)), "X-Pad", strings.Repeat("p", 12<<10))
			if resp, _ := c.do(ok); resp.StatusCode != http.StatusOK {
				t.Fatalf("a request with 12 KiB of headers got %d, want 200", resp.StatusCode)
			}
			big := c.get(dnsParam(buildQuery(t, 0, "big.example.", true)), "X-Pad", strings.Repeat("p", 24<<10))
			requireHeaderCapRefusal(t, c, big)
		})
	}
}

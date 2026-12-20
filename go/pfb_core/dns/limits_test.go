package dns

import (
	"net"
	"net/http"
	"strings"
	"testing"
)

// DoH and DoQ have 128 connections each: a full DoQ budget does not shut DoH out, and the 129th of either is refused.
func TestDoHAndDoQHave128ConnectionsEach(t *testing.T) {
	r, m, doqAddr := newDoQRig(t, rigConfig{acl: aclMixed, perAddr: noAddrCap})
	r.autoAnswer(echoAnswer)
	dohAddr := r.serveDoH(m)
	for range 128 {
		dialDoQ(t, doqAddr, m, "") // fails the test if refused
	}
	c := newDoHClient(t, dohAddr, m, dohOptions{})
	if resp, _ := c.do(c.get(dnsParam(buildQuery(t, 0, "doh.example.", true)))); resp.StatusCode != http.StatusOK {
		t.Fatalf("a DoH query next to 128 DoQ connections got %d, want 200", resp.StatusCode)
	}
	for range 127 { // the client above holds the first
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
	requireDoQRefusedBeforeTheHandshake(t, doqAddr, m, "")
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
			resp, err := c.http.Do(big)
			if err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					t.Fatal("a request with 24 KiB of headers was answered 200, want it refused")
				}
			}
		})
	}
}

package main

import (
	"errors"
	"net/http"
	"net/netip"
	"testing"
	"time"
)

// What the request bodies of DoH hold of their budget: a POST holds its Content-Length, or a whole DNS message when it has
// none, from its headers until it is answered or ends otherwise. A Content-Length over a DNS message is refused for its size,
// whatever the budget holds.

// fillBodyBudget holds POSTs that wait for their bodies until all but free bytes of the budget are held. Each address may
// hold half of the DoH and DoQ queries in flight, so two addresses do it; one at a time, so that a client opens a connection
// only when the one before has no stream left.
func fillBodyBudget(t *testing.T, addr netip.AddrPort, m tlsMaterial, free int64) {
	t.Helper()
	held := int64(0)
	for _, source := range []string{"127.0.0.21", "127.0.0.22"} {
		c := newDoHClient(t, addr, m, dohOptions{source: source, h2: true})
		for range maxMuxInflight / 2 {
			size := min(int64(maxWire), maxDoHBodies-free-held)
			if size == 0 {
				return
			}
			startPOST(t, c, size).awaitContinue(t, "a POST within the budget")
			held += size
		}
	}
	if held != maxDoHBodies-free {
		t.Fatalf("the POSTs held %d bytes of the budget, want %d", held, maxDoHBodies-free)
	}
}

func TestDoHPOSTWithoutALengthIsChargedAWholeDNSMessageAndAnOversizedOneIsRefusedForItsSize(t *testing.T) {
	r, m, addr := newDoHRig(t)
	r.autoAnswer(echoAnswer)
	const free = 100
	fillBodyBudget(t, addr, m, free)

	for _, h2 := range []bool{false, true} {
		c := newDoHClient(t, addr, m, dohOptions{source: "127.0.0.23", h2: h2})
		// Given a POST without a Content-Length (HTTP/1.1 chunked, HTTP/2 without the header)
		p := startPOST(t, c, -1)
		// Then it is charged a whole DNS message: over what is free, it is told to retry later, unread
		p.requireUnread(t, protoName(h2)+" POST without a Content-Length")
		requireRetryLater(t, protoName(h2)+" POST without a Content-Length", p.resp)

		// Given a POST whose Content-Length is over a DNS message, then it gets 413 unread, not the budget's 503
		p = startPOST(t, c, maxWire+1)
		p.requireUnread(t, protoName(h2)+" POST over 65535 bytes")
		if p.status() != http.StatusRequestEntityTooLarge {
			t.Fatalf("%s POST over 65535 bytes with the budget full: status %v (err %v), want 413", protoName(h2), p.status(), p.err)
		}
	}
	// A POST with a Content-Length within what is free is charged that length and admitted
	startPOST(t, newDoHClient(t, addr, m, dohOptions{source: "127.0.0.23", h2: true}), free).awaitContinue(t, "a POST of what is free")
	r.requireNoOtherQuery()
}

// Every way a POST that took its share of the budget ends gives the share back.
func TestDoHBodyBudgetIsGivenBackWhenAPOSTEnds(t *testing.T) {
	query := func(t *testing.T) []byte { return buildQuery(t, 0, "example.", true) }
	for _, tc := range []struct {
		name   string
		answer func(q decidedQuery) []byte
		send   func(t *testing.T, c *dohClient)
	}{
		{name: "answered", answer: echoAnswer, send: func(t *testing.T, c *dohClient) {
			if resp, _ := c.do(c.post(dohPath, dohMediaType, query(t))); resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d, want 200", resp.StatusCode)
			}
		}},
		{name: "refused for its media type", send: func(t *testing.T, c *dohClient) {
			if resp, _ := c.do(c.post(dohPath, "text/plain", query(t))); resp.StatusCode != http.StatusUnsupportedMediaType {
				t.Fatalf("status %d, want 415", resp.StatusCode)
			}
		}},
		{name: "not a query", send: func(t *testing.T, c *dohClient) {
			if resp, _ := c.do(c.post(dohPath, dohMediaType, []byte("short"))); resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status %d, want 400", resp.StatusCode)
			}
		}},
		{name: "dropped by the decider", answer: func(decidedQuery) []byte { return nil }, send: func(t *testing.T, c *dohClient) {
			if resp, err := c.http.Do(c.post(dohPath, dohMediaType, query(t))); err == nil {
				resp.Body.Close()
				t.Fatalf("status %d, want the request aborted", resp.StatusCode)
			}
		}},
		{name: "body abandoned by the client", send: func(t *testing.T, c *dohClient) {
			p := startPOST(t, c, 100)
			p.awaitContinue(t, "a POST whose body is abandoned")
			_, _ = p.body.Write([]byte("part"))
			_ = p.body.CloseWithError(errors.New("abandoned"))
			<-p.done
		}},
	} {
		for _, h2 := range []bool{false, true} {
			t.Run(protoName(h2)+"/"+tc.name, func(t *testing.T) {
				r, m, addr := newDoHRig(t)
				if tc.answer != nil {
					r.autoAnswer(tc.answer)
				}
				tc.send(t, newDoHClient(t, addr, m, dohOptions{source: clientAllowed, h2: h2}))
				for deadline := time.Now().Add(watchdog); r.g.dohBodies.n.Load() != 0; time.Sleep(time.Millisecond) {
					if time.Now().After(deadline) {
						t.Fatalf("%v after the POST ended its requests still hold %d bytes of the body budget, want 0", watchdog, r.g.dohBodies.n.Load())
					}
				}
			})
		}
	}
}

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"strings"
	"sync"
	"testing"
)

// deciderShare is what one client address may hold of the outstanding ids, abandoned ones included: half of them, as each
// other per-address share is half of its budget.
const deciderShare = maxOutstandingIDs / 2

// shareDecider plays a decider that never finishes the queries of one client (their ids stay reserved, as for a decider
// still working on them) and answers every other client's query at once. It records the ids it holds.
type shareDecider struct {
	p      *peer
	holdIP string
	mu     sync.Mutex
	held   []uint32
}

func (s *shareDecider) run() {
	for {
		var head [4]byte
		if _, err := io.ReadFull(s.p.conn, head[:]); err != nil {
			return
		}
		body := make([]byte, binary.BigEndian.Uint32(head[:]))
		if _, err := io.ReadFull(s.p.conn, body); err != nil {
			return
		}
		typ, id, payload := body[0], binary.BigEndian.Uint32(body[1:5]), body[5:]
		if typ != tQuery {
			continue
		}
		if string(payload[2:2+int(payload[1])]) == s.holdIP {
			s.mu.Lock()
			s.held = append(s.held, id)
			s.mu.Unlock()
			continue
		}
		if _, err := s.p.conn.Write(pack(tAnswer, id, []byte("answered"))); err != nil {
			return
		}
	}
}

func (s *shareDecider) first() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.held[0]
}

// A client that sends queries and goes away before they are answered (a TCP or DoT client that closes its connection)
// leaves their ids reserved until the decider's final frame. That work stays charged to the client: at its share of the
// table its next query is answered SERVFAIL, with nothing sent to the decider, while every other client's query is still
// asked and answered. Once the decider finishes one of the client's queries, the client may ask again.
func TestAClientThatAbandonsItsQueriesIsHeldToItsShareOfTheOutstandingIDs(t *testing.T) {
	const leaver, other = "192.0.2.21", "192.0.2.22"
	d, p, logs := readyPeer(t)
	dec := &shareDecider{p: p, holdIP: leaver}
	go dec.run()

	gone, leave := context.WithCancel(t.Context())
	leave() // the client has gone: each query is abandoned as soon as it is sent
	refusedAt := -1
	for i := range maxOutstandingIDs {
		_, err := d.Decide(gone, netip.MustParseAddr(leaver), netip.Addr{}, "", clientTCP, []byte("q"), noForward(t))
		if errors.Is(err, errDeciderBusy) {
			refusedAt = i
			break
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("abandoned query %d of the client ended with %v, want %v", i, err, context.Canceled)
		}
	}
	if refusedAt != deciderShare {
		t.Fatalf("the client that abandons its queries was first refused at query %d (-1: never, the whole table is its), want %d: its share of the %d ids",
			refusedAt, deciderShare, maxOutstandingIDs)
	}

	r := result(t, decide(d, t.Context(), other, []byte("q"), noForward(t)))
	if r.err != nil || string(r.answer) != "answered" {
		t.Fatalf("another client's query got (%q, %v), want the decider's answer: one client's abandoned queries kept it out", r.answer, r.err)
	}
	if n := strings.Count(logs.joined(), "client address limit of 2048 decider queries"); n != 1 {
		t.Fatalf("the client reaching its share must be logged once, got %d lines: %s", n, logs.joined())
	}

	d.finish(dec.first(), nil) // the decider's final frame for one of the client's queries
	if _, err := d.Decide(gone, netip.MustParseAddr(leaver), netip.Addr{}, "", clientTCP, []byte("q"), noForward(t)); !errors.Is(err, context.Canceled) {
		t.Fatalf("after the decider finished one of its queries the client's next one ended with %v, want it asked (%v)", err, context.Canceled)
	}
}

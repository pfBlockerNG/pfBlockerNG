package dns

import (
	"context"
	"testing"
)

// A query the client abandons says nothing about its upstream: the upstream does not cool down, and the next query asks
// it first again (#4298).
func TestFwdAnAbandonedQueryDoesNotCoolItsUpstreamDown(t *testing.T) {
	asked := 0
	a, aHits := fwdPlainRig.serve(t, nil, func(q []byte) []byte {
		if asked++; asked == 1 { // silent to the query that is abandoned, then answering
			return nil
		}
		return fwdAnswer("192.0.2.1")(q)
	})
	b, _ := fwdPlainRig.serve(t, nil, fwdAnswer("192.0.2.2"))
	r := fwdTestRoute(t, fwdTestConfig(newFwdFakeClock(), nil, nil), a, b)
	q := buildQuery(t, 0x7777, "www.example.", true)
	ctx, cancel := context.WithCancel(t.Context())
	done := fwdAsync(ctx, r, q)
	recvHit(t, aHits)
	cancel()
	if res := fwdWait(t, done); res.err == nil {
		t.Fatalf("abandoned query = %x, want an error", res.reply)
	}

	if got := answerIP(t, q, mustAnswer(t, fwdCtx(t), r, q)); got != "192.0.2.1" {
		t.Fatalf("next query = %s, want A asked again and answering (192.0.2.1), not B", got)
	}
}

// No transport forwards a message too short to carry a DNS header; DoQ would otherwise frame and send it as it is.
func TestFwdNoTransportForwardsAMessageWithoutAHeader(t *testing.T) {
	serverTLS, roots := fwdPKI(t)
	for _, rig := range fwdAllRigs() {
		t.Run(rig.name, func(t *testing.T) {
			server, hits := rig.serve(t, serverTLS, fwdAnswer("192.0.2.1"))
			r := fwdTestRoute(t, fwdTestConfig(newFwdFakeClock(), roots, nil), server)
			for _, size := range []int{0, 1, dnsHeaderLen - 1} {
				if reply, err := r.exchange(fwdCtx(t), make([]byte, size)); err == nil {
					t.Fatalf("exchange(%d bytes) = %x, want an error", size, reply)
				}
			}
			// A whole query after them is the completion barrier: every message before it has been sent or dropped.
			q := buildQuery(t, 0x8888, "www.example.", true)
			mustAnswer(t, fwdCtx(t), r, q)
			if h := recvHit(t, hits); len(h.wire) < dnsHeaderLen {
				t.Fatalf("the upstream got a %d-byte message, want only the whole query", len(h.wire))
			}
			if n := len(hits); n != 0 {
				t.Fatalf("the upstream got %d more messages, want only the whole query", n)
			}
		})
	}
}

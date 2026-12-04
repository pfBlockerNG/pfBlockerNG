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

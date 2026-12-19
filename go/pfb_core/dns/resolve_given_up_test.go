package dns

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// Issue #5031: the decider may answer without waiting for a forward. What the forward uses, a TCP client's upstream connections among it,
// is closed once the query is answered, so the query is not answered before the forward has ended.
func TestAForwardGivenUpOnEndsBeforeItsQueryDoes(t *testing.T) {
	asked := make(chan struct{})
	var ended atomic.Bool
	fwd := func(ctx context.Context, _ []byte) []byte {
		close(asked)
		<-ctx.Done()
		time.Sleep(20 * time.Millisecond) // an exchange takes a moment to unwind
		ended.Store(true)
		return nil
	}
	decide := func(_ []byte, _ string, fwd func([]byte) []byte, _, _, _ string) []byte {
		go fwd(nil)
		<-asked
		return []byte("answer")
	}
	g := newGateway(nil, decide, nil, time.Minute, t.Logf)
	if got := g.resolve(t.Context(), netip.MustParseAddr("192.0.2.1"), netip.Addr{}, clientTCP, nil, fwd); string(got) != "answer" {
		t.Errorf("resolve = %q, want the decider's answer", got)
	}
	if !ended.Load() {
		t.Error("the query is over while its forward still runs")
	}
}

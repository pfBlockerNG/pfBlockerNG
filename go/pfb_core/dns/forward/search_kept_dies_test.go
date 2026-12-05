package forward

import (
	"context"
	"crypto/tls"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// heldClient is a fake client that, for a transport in hold, says it was entered and waits until hold's channel closes.
type heldClient struct {
	fakeClient
	hold    map[Transport]chan struct{}
	entered chan Transport
}

func (c heldClient) exchange(ctx context.Context, wire []byte) ([]byte, error) {
	if ch := c.hold[c.t]; ch != nil {
		c.entered <- c.t
		select {
		case <-ch:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return c.fakeClient.exchange(ctx, wire)
}

// Scenario (#4414 round 4): the kept transport dies under two queries in flight. Each tried it first, out of order, so neither
// moves the search past it: the next query goes back to the top of the order, and the server never rests while DoQ answers.
func TestTheKeptTransportDyingUnderTwoQueriesNeitherSkipsTheSearchPastItNorRestsTheServer(t *testing.T) {
	f := newFakeTransports(DoT)
	hold := map[Transport]chan struct{}{DoT: make(chan struct{}), DoQ: make(chan struct{})}
	entered := make(chan Transport, 16)
	r := newRouter(t, Config{Servers: []Server{{Transport: Auto, Addr: netip.MustParseAddrPort("192.0.2.1:0"), Host: "dns.test"}}},
		newClock(), Seams{})
	r.dial = func(s Server, _ netip.Addr, _ time.Duration, _ *tls.Config) client {
		return heldClient{fakeClient{f, s.Transport}, hold, entered}
	}
	u := r.def.upstreams[0]
	u.mark(0, DoT, nil, 0) // DoT is kept

	f.set(DoQ) // DoT dies; DoQ answers once released
	ctx, cancel := context.WithCancel(context.Background())
	var queries sync.WaitGroup
	t.Cleanup(func() { // a failed assertion leaves queries held: end them, and wait for them
		cancel()
		queries.Wait()
	})
	ask := func(ctx context.Context, name string) <-chan []byte {
		wire, done := query(t, name, dnsmessage.TypeA, false, false), make(chan []byte, 1)
		queries.Go(func() { done <- r.Exchange(ctx, wire, nil) })
		return done
	}
	enters := func(want Transport, early <-chan []byte) {
		t.Helper()
		select {
		case got := <-entered:
			if got != want {
				t.Fatalf("a query asked %s; want %s", got, want)
			}
		case <-early:
			t.Fatalf("a query finished before it asked %s", want)
		case <-time.After(watchdog):
			t.Fatalf("no query asked %s", want)
		}
	}
	first, second := ask(ctx, "a.example."), ask(ctx, "b.example.")
	enters(DoT, nil)
	enters(DoT, nil)
	close(hold[DoT]) // both fail DoT and wait at DoQ
	enters(DoQ, nil)
	enters(DoQ, nil)

	for _, name := range []string{"c.example.", "d.example."} {
		qctx, qcancel := context.WithCancel(ctx)
		done := ask(qctx, name)
		enters(DoQ, done) // from the top, not over DoT alone
		qcancel()
		if <-done != nil {
			t.Errorf("%s answered although its caller gave up", name)
		}
	}
	if !u.healthy() {
		t.Error("the server rests although DoQ answers")
	}
	close(hold[DoQ])
	for _, done := range []<-chan []byte{first, second} {
		if <-done == nil {
			t.Error("a query in flight was not answered over DoQ")
		}
	}
	if reply := <-ask(ctx, "e.example."); reply == nil || f.count(DoQ) < 3 {
		t.Errorf("the next query was not answered over DoQ (DoQ asked %d times)", f.count(DoQ))
	}
}

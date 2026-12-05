package forward

import (
	"context"
	"crypto/tls"
	"net/netip"
	"slices"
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
	u.mark(DoT, nil, 0) // DoT is kept

	f.set(DoQ) // DoT dies; DoQ answers once released
	ask := func(ctx context.Context, name string) []byte {
		return r.Exchange(ctx, query(t, name, dnsmessage.TypeA, false, false), nil)
	}
	done := make(chan []byte, 2)
	for _, name := range []string{"a.example.", "b.example."} {
		go func() { done <- ask(context.Background(), name) }()
	}
	for range 2 {
		if got := <-entered; got != DoT {
			t.Fatalf("a query in flight asked %s first; want the kept DoT", got)
		}
	}
	close(hold[DoT]) // both fail DoT and wait at DoQ
	for range 2 {
		<-entered
	}

	for _, name := range []string{"c.example.", "d.example."} {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		ask(ctx, name)
		cancel()
		var asked []Transport
		for len(entered) > 0 {
			asked = append(asked, <-entered)
		}
		if asked = slices.DeleteFunc(asked, func(t Transport) bool { return t == DoT }); len(asked) == 0 || asked[0] != DoQ {
			t.Errorf("%s was asked over DoT alone; want the search from the top, DoQ first", name)
		}
	}
	if !u.healthy() {
		t.Error("the server rests although DoQ answers")
	}
	close(hold[DoQ])
	for range 2 {
		if <-done == nil {
			t.Error("a query in flight was not answered over DoQ")
		}
	}
	if reply := ask(context.Background(), "e.example."); reply == nil || f.count(DoQ) < 3 {
		t.Errorf("the next query was not answered over DoQ (DoQ asked %d times)", f.count(DoQ))
	}
}

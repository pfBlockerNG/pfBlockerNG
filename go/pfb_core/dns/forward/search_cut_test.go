package forward

import (
	"context"
	"crypto/tls"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// cutCtx is a query's context whose deadline the test runs out: once cut, it is done and says DeadlineExceeded.
type cutCtx struct {
	context.Context
	done chan struct{}
}

func newCutCtx() *cutCtx { return &cutCtx{context.Background(), make(chan struct{})} }

func (c *cutCtx) Done() <-chan struct{} { return c.done }

func (c *cutCtx) Err() error {
	select {
	case <-c.done:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

// endingClient counts its transport as asked, then ends the query (end) before the transport answers.
type endingClient struct {
	f   *fakeTransports
	t   Transport
	end func()
}

func (c endingClient) exchange(ctx context.Context, _ []byte) ([]byte, error) {
	c.f.mu.Lock()
	c.f.asked[c.t]++
	c.f.mu.Unlock()
	c.end()
	return nil, ctx.Err()
}

func (endingClient) close() {}

// Scenario (#4414 CodeRabbit): a transport that uses up the query's whole deadline (DoQ silently dropped at each of a host's
// addresses) counts as failing: the next query goes on with the next transport, so the search reaches DoH3, DoH2 and DoT, and a
// server on which every transport runs out the deadline twice over rests for downFor.
func TestAQueryDeadlineRunningOutDuringATransportCountsAsThatTransportFailing(t *testing.T) {
	f := newFakeTransports()
	r := newRouter(t, Config{Servers: []Server{{Transport: Auto, Addr: netip.MustParseAddrPort("192.0.2.1:0"), Host: "dns.test"}}},
		newClock(), Seams{})
	var ctx *cutCtx
	r.dial = func(s Server, _ netip.Addr, _ time.Duration, _ *tls.Config) client {
		return endingClient{f, s.Transport, func() { close(ctx.done) }}
	}
	u := r.def.upstreams[0]
	for i, want := range slices.Concat(encryptedOrder, encryptedOrder) {
		ctx = newCutCtx()
		before := f.count(want)
		if r.Exchange(ctx, query(t, "cut.example.", dnsmessage.TypeA, false, false), nil) != nil {
			t.Fatalf("query %d answered although its deadline ran out", i+1)
		}
		if f.count(want) != before+1 {
			t.Fatalf("query %d did not ask %s; asked so far: %v", i+1, want, f.asked)
		}
	}
	if u.healthy() {
		t.Error("the server does not rest although every transport ran out the deadline twice")
	}
}

// Scenario (#4414 CodeRabbit): a query its caller gives up on records nothing: the next query asks the same transport again.
func TestAQueryItsCallerCancelsDuringATransportRecordsNothing(t *testing.T) {
	f := newFakeTransports()
	r := newRouter(t, Config{Servers: []Server{{Transport: Auto, Addr: netip.MustParseAddrPort("192.0.2.1:0"), Host: "dns.test"}}},
		newClock(), Seams{})
	var cancel context.CancelFunc
	r.dial = func(s Server, _ netip.Addr, _ time.Duration, _ *tls.Config) client {
		return endingClient{f, s.Transport, func() { cancel() }}
	}
	u := r.def.upstreams[0]
	for range 2 {
		var ctx context.Context
		ctx, cancel = context.WithCancel(context.Background())
		reply := r.Exchange(ctx, query(t, "gone.example.", dnsmessage.TypeA, false, false), nil)
		cancel()
		if reply != nil {
			t.Fatal("a cancelled query answered")
		}
	}
	if f.count(DoQ) != 2 || f.count(DoH3) != 0 {
		t.Errorf("asked %v; want DoQ twice and nothing else: a cancelled query moves the search nowhere", f.asked)
	}
	if s := u.state(); s.LastError != "" || !u.healthy() {
		t.Errorf("%+v; want no error recorded and the server up", s)
	}
}

// gate is one ask over a gated transport, waiting for the test to say whether it answers.
type gate struct {
	t  Transport
	ok chan bool
}

// gatedClient hands each ask over a gated transport to the test, and answers or fails as the test says.
type gatedClient struct {
	fakeClient
	gated map[Transport]bool
	calls chan gate
}

func (c gatedClient) exchange(ctx context.Context, wire []byte) ([]byte, error) {
	if !c.gated[c.t] {
		return c.fakeClient.exchange(ctx, wire)
	}
	g := gate{c.t, make(chan bool, 1)}
	select {
	case c.calls <- g:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case ok := <-g.ok:
		if !ok {
			return nil, errors.New(string(c.t) + ": refused")
		}
		return c.fakeClient.exchange(ctx, wire)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Scenario (#4414 CodeRabbit): a failure that lands after the search started again (another query kept DoT, and a third lost it)
// belongs to the search that was thrown away: it does not move the new search past DoQ, DoH3 and DoH2.
func TestAFailureFromASearchBeforeTheKeptTransportChangedMovesTheNewSearchNowhere(t *testing.T) {
	f := newFakeTransports(DoH2, DoT) // DoQ and DoH3 fail at once; DoH2 and DoT answer or fail as the test says
	r := newRouter(t, Config{Servers: []Server{{Transport: Auto, Addr: netip.MustParseAddrPort("192.0.2.1:0"), Host: "dns.test"}}},
		newClock(), Seams{})
	calls := make(chan gate)
	r.dial = func(s Server, _ netip.Addr, _ time.Duration, _ *tls.Config) client {
		return gatedClient{fakeClient{f, s.Transport}, map[Transport]bool{DoH2: true, DoT: true}, calls}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{}, 4)
	var queries sync.WaitGroup
	t.Cleanup(func() { // a failed assertion leaves queries waiting at their gates: end them, and wait for them
		cancel()
		queries.Wait()
	})
	ask := func(name string) {
		wire := query(t, name, dnsmessage.TypeA, false, false)
		queries.Go(func() {
			r.Exchange(ctx, wire, nil)
			done <- struct{}{}
		})
	}
	at := func(want Transport) gate {
		t.Helper()
		select {
		case g := <-calls:
			if g.t != want {
				t.Fatalf("a query asked %s; want %s", g.t, want)
			}
			return g
		case <-time.After(watchdog):
			t.Fatalf("no query asked %s", want)
			return gate{}
		}
	}
	finished := func() {
		t.Helper()
		select {
		case <-done:
		case <-time.After(watchdog):
			t.Fatal("a query did not finish")
		}
	}

	ask("a.example.") // A: DoQ and DoH3 fail; A waits at DoH2
	a := at(DoH2)
	ask("b.example.") // B goes on at DoH2, which fails, then DoT answers: DoT is kept
	at(DoH2).ok <- false
	at(DoT).ok <- true
	finished()
	ask("c.example.") // C loses the kept DoT, fails the rest: the search starts again from DoQ
	at(DoT).ok <- false
	at(DoH2).ok <- false
	finished()
	a.ok <- false // A's DoH2 fails late, for the search thrown away; A waits at DoT
	aDoT := at(DoT)

	doq := f.count(DoQ)
	ask("d.example.")
	at(DoH2).ok <- true // D asked DoQ and DoH3 first, from the top
	finished()
	if f.count(DoQ) != doq+1 {
		t.Errorf("D asked DoQ %d times; want once: the new search starts at the top", f.count(DoQ)-doq)
	}
	aDoT.ok <- false
	finished()
}

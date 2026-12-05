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

// Scenario (#4414 CodeRabbit): two queries that began before DoT was kept fail DoT late, each the last transport of its
// search. Their searches ended when DoT was kept, so neither counts as the server failing: the search is not started again,
// and the server, answering over DoT, does not rest.
func TestQueriesWhoseSearchEndedNeverRestTheServerByFailingLate(t *testing.T) {
	f := newFakeTransports(DoT)
	r := newRouter(t, Config{Servers: []Server{{Transport: Auto, Addr: netip.MustParseAddrPort("192.0.2.1:0"), Host: "dns.test"}}},
		newClock(), Seams{})
	calls := make(chan gate)
	r.dial = func(s Server, _ netip.Addr, _ time.Duration, _ *tls.Config) client {
		return gatedClient{fakeClient{f, s.Transport}, map[Transport]bool{DoT: true}, calls}
	}
	u := r.def.upstreams[0]
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{}, 3)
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
	at := func() gate {
		t.Helper()
		select {
		case g := <-calls:
			return g
		case <-time.After(watchdog):
			t.Fatal("no query asked DoT")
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

	ask("a.example.") // DoQ, DoH3 and DoH2 fail; A waits at DoT
	a := at()
	ask("b.example.") // B goes on at DoT and waits there too
	b := at()
	ask("c.example.") // C answers over DoT: DoT is kept, and A's and B's search has ended
	at().ok <- true
	finished()
	a.ok <- false
	finished()
	b.ok <- false
	finished()

	if s := u.state(); !s.Up || s.Transport != DoT {
		t.Errorf("%+v; want the server up, DoT kept: the late failures belong to a search that ended", s)
	}
	u.mu.Lock()
	failures, next := u.failures, u.next
	u.mu.Unlock()
	if failures != 0 || next != 0 {
		t.Errorf("failures %d, next %d; want 0 and 0", failures, next)
	}
}

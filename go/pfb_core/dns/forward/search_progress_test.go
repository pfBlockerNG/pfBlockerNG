package forward

import (
	"context"
	"crypto/tls"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// slowClient fails its transport; for the one transport named expire, it also ends the query, as a query deadline does that runs
// out while that transport is still being tried.
type slowClient struct {
	f      *fakeTransports
	t      Transport
	expire func()
}

func (c slowClient) exchange(ctx context.Context, wire []byte) ([]byte, error) {
	if c.expire != nil {
		c.expire()
		return nil, ctx.Err()
	}
	return fakeClient{c.f, c.t}.exchange(ctx, wire)
}

func (slowClient) close() {}

// Scenario (#4410): a query whose deadline runs out partway down the encrypted order does not throw the search away: the next
// query goes on from the transport it was trying, not from DoQ again, so a server whose DoQ and DoH3 are silently dropped still
// comes to answer over DoH2 or DoT.
func TestASearchCutShortByTheQueryDeadlineGoesOnWithTheNextQuery(t *testing.T) {
	f := newFakeTransports("doh2")
	r := newRouter(t, Config{Servers: []Server{{Transport: Encrypted, Addr: netip.MustParseAddrPort("192.0.2.1:0"), Host: "dns.test"}}},
		newClock(), Seams{})
	ctx, cancel := context.WithCancel(context.Background())
	first := true
	r.dial = func(s Server, _ netip.Addr, _ time.Duration, _ *tls.Config) client {
		if s.Transport == DoH3 && first {
			first = false
			return slowClient{f: f, t: s.Transport, expire: func() { f.mu.Lock(); f.asked[DoH3]++; f.mu.Unlock(); cancel() }}
		}
		return fakeClient{f, s.Transport}
	}
	if out := r.Exchange(ctx, query(t, "slow.example.", dnsmessage.TypeA, false, false), nil); out != nil {
		t.Fatalf("the first query answered although its deadline ran out during DoH3")
	}
	r.def.upstreams[0].mu.Lock()
	for k := range r.def.upstreams[0].clients { // the DoH3 client that ended the first query is done with
		if k.t == DoH3 {
			delete(r.def.upstreams[0].clients, k)
		}
	}
	r.def.upstreams[0].mu.Unlock()
	if !answered(t, r) {
		t.Fatal("the next query was not answered over DoH2")
	}
	if f.count(DoQ) != 1 {
		t.Errorf("DoQ asked %d times, want once: the next query goes on from DoH3, not from the top", f.count(DoQ))
	}
}

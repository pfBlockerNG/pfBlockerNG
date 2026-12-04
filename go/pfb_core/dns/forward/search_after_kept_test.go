package forward

import (
	"context"
	"crypto/tls"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Scenario (#4410): once the kept transport failed, a search that the query deadline then cuts short goes on with the next query
// from the transport it was trying, not from one the search already left behind.
func TestASearchCutShortAfterTheKeptTransportFailedGoesOnWhereItStopped(t *testing.T) {
	f := newFakeTransports(DoQ)
	r := newRouter(t, Config{Servers: []Server{{Transport: Encrypted, Addr: netip.MustParseAddrPort("192.0.2.1:0"), Host: "dns.test"}}},
		newClock(), Seams{})
	ctx, cancel := context.WithCancel(context.Background())
	first := true
	r.dial = func(s Server, _ netip.Addr, _ time.Duration, _ *tls.Config) client {
		if s.Transport == DoH2 && first {
			first = false
			return slowClient{f: f, t: s.Transport, expire: func() { f.mu.Lock(); f.asked[DoH2]++; f.mu.Unlock(); cancel() }}
		}
		return fakeClient{f, s.Transport}
	}
	if !answered(t, r) {
		t.Fatal("the first query was not answered over DoQ")
	}
	f.set(DoT)
	if out := r.Exchange(ctx, query(t, "slow.example.", dnsmessage.TypeA, false, false), nil); out != nil {
		t.Fatalf("the second query answered although its deadline ran out during DoH2")
	}
	r.def.upstreams[0].mu.Lock()
	for k := range r.def.upstreams[0].clients { // the DoH2 client that ended the second query is done with
		if k.t == DoH2 {
			delete(r.def.upstreams[0].clients, k)
		}
	}
	r.def.upstreams[0].mu.Unlock()
	if !answered(t, r) {
		t.Fatal("the third query was not answered over DoT")
	}
	if f.count(DoH3) != 1 {
		t.Errorf("DoH3 asked %d times, want once: the third query goes on from DoH2, where the second stopped", f.count(DoH3))
	}
}

package forward

import (
	"crypto/tls"
	"errors"
	"net/netip"
	"testing"
	"time"
)

// Scenario (#4410 review): while no transport is kept, the search never goes back. One query moved on to DoT; a slower one then
// fails DoQ, a transport the search already left. The next query starts at DoT, not at DoH3.
func TestASlowerQueryThatFailsAnEarlierTransportNeverSendsTheSearchBack(t *testing.T) {
	f := newFakeTransports(DoT)
	r := newRouter(t, Config{Servers: []Server{{Transport: Auto, Addr: netip.MustParseAddrPort("192.0.2.1:0"), Host: "dns.test"}}},
		newClock(), Seams{})
	r.dial = func(s Server, _ netip.Addr, _ time.Duration, _ *tls.Config) client { return fakeClient{f, s.Transport} }
	u := r.def.upstreams[0]
	u.mark(0, DoH2, errors.New("doh2: refused"), 3) // the faster query: DoQ, DoH3 and DoH2 failed, DoT next
	u.mark(0, DoQ, errors.New("doq: timeout"), 1)   // the slower one, still at DoQ
	if !answered(t, r) {
		t.Fatal("the next query was not answered over DoT")
	}
	for _, back := range []Transport{DoQ, DoH3, DoH2} {
		if n := f.count(back); n != 0 {
			t.Errorf("%s asked %d times; want none: the search had moved on to DoT", back, n)
		}
	}
}

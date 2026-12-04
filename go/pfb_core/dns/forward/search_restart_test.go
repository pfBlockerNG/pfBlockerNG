package forward

import (
	"net/netip"
	"testing"
)

// Scenario (#4410 review): once no transport of an Encrypted (Auto) server answered, the next query searches from the top again,
// so DoQ coming back is found.
func TestASearchThatFoundNothingStartsAgainFromTheTop(t *testing.T) {
	f := newFakeTransports()
	r := fakeRouter(t, f, Server{Transport: Auto, Addr: netip.MustParseAddrPort("192.0.2.1:0"), Host: "dns.test"})
	if answered(t, r) {
		t.Fatal("answered although no transport answers")
	}
	f.set(DoQ)
	if !answered(t, r) || f.count(DoQ) != 2 {
		t.Errorf("after DoQ came back: DoQ asked %d times; want the second query answered over DoQ", f.count(DoQ))
	}
}

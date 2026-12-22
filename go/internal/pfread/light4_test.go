package pfread

import (
	"net/netip"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/pfnl"
)

// The last rule that matches decides, unless one is quick: a block return that is not quick drops a ping as well.
func TestBlockReturnThatIsNotQuickDropsICMP(t *testing.T) {
	l := &Loaded{Rules: map[uint8][]pfnl.Rule{pfnl.Filter: {{Action: drop, Dir: in, Flags: returnBoth}}}}
	if res, err := fwsim.Simulate(Convert(l), testEnv(), packetTo(1, "198.51.100.9", 0)); err != nil || res.Verdict != fwsim.Blocked {
		t.Errorf("got %+v, %v, want blocked", res, err)
	}
}

// A route that the routing table has, though the answer names no interface, is a route for no-route.
func TestARouteWithoutAnInterfaceIsARoute(t *testing.T) {
	e := testEnv()
	e.Lookup = func(netip.Addr) []fwsim.Route {
		return []fwsim.Route{{ID: "route/198.51.100.0/24", Why: "route_interface"}}
	}
	if got := e.Holds("no-route", netip.MustParseAddr("198.51.100.9"), ""); got.Is != fwsim.No {
		t.Errorf("got %+v, want No", got)
	}
}

// pf applies endpoint-independent to UDP alone: a rule for all protocols assumes it for UDP.
func TestEndpointIndependentIsAssumedForUDPAlone(t *testing.T) {
	l := &Loaded{Rules: map[uint8][]pfnl.Rule{pfnl.NAT: {{Action: pfnl.NAT, Family: inet,
		RDR: pfnl.Pool{Targets: []pfnl.Target{{Addr: net("203.0.113.1/32")}}, Opts: 0x40}}}}}
	rs := Convert(l)
	for proto, want := range map[uint8]string{udp: "endpoint_independent", tcp: ""} {
		res, err := fwsim.Simulate(rs, testEnv(), packetTo(proto, "198.51.100.9", 443))
		var got []string
		for _, s := range res.Steps {
			if s.Rule == "nat/0" {
				got = s.Assumes
			}
		}
		if err != nil || (want == "") != (len(got) == 0) || want != "" && got[0] != want {
			t.Errorf("proto %d: assumes %q, %v, want %q", proto, got, err, want)
		}
	}
}

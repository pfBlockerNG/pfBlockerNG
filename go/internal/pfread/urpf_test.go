package pfread

import (
	"net/netip"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
)

// The kernel has one route to an address of its own, of one of the interfaces that have it; which one is not read.
func TestURPFOfAnAddressOnTwoInterfaces(t *testing.T) {
	e := testEnv()
	e.Addrs["igb2"] = append(e.Addrs["igb2"], netip.MustParsePrefix("203.0.113.1/24"))
	for in, want := range map[string]fwsim.Holding{"igb0": {Why: "route_interface"}, "igb2": {Why: "route_interface"}, "igb1": {Is: fwsim.Yes}} {
		if got := e.Holds("urpf-failed", netip.MustParseAddr("203.0.113.1"), in); got != want {
			t.Errorf("in on %s: got %+v, want %+v", in, got, want)
		}
	}
}

// An interface that is down may keep its address, without the route to it: then the route that the kernel does have counts.
func TestURPFOfAnAddressWithoutItsOwnRoute(t *testing.T) {
	for in, want := range map[string]fwsim.Truth{"igb0": fwsim.No, "igb2": fwsim.Yes} { // the default route leaves by igb0
		if got := testEnv().Holds("urpf-failed", netip.MustParseAddr("192.168.2.1"), in); got.Is != want {
			t.Errorf("in on %s: got %+v, want %v", in, got, want)
		}
	}
}

// pf_routable skips the check on an IPsec interface: what comes in on one never fails it. FreeBSD puts those in the group enc.
func TestURPFHoldsNothingOnAnIPsecInterface(t *testing.T) {
	e := testEnv()
	e.Groups = map[string][]string{"enc": {"enc0"}}
	for _, a := range []string{"198.51.100.9", "198.18.0.1"} { // routed out igb0, and not routed
		if got := e.Holds("urpf-failed", netip.MustParseAddr(a), "enc0"); got.Is != fwsim.No {
			t.Errorf("%s in on enc0: got %+v, want No", a, got)
		}
	}
	if got := e.Holds("urpf-failed", netip.MustParseAddr("198.51.100.9"), "igb1"); got.Is != fwsim.Yes {
		t.Errorf("in on igb1: got %+v, want Yes", got)
	}
}

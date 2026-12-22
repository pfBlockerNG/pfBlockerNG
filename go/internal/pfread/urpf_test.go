package pfread

import (
	"net/netip"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
)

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

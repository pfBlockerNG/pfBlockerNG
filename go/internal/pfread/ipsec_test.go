package pfread

import (
	"net/netip"
	"reflect"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
)

// A route-based tunnel's policy (scope=ifnet) holds only what the routing table already sends into its ipsec interface; a bypass that
// names a protocol or a port, or that cannot be read, may not hold the packet, so a later policy may take it.
func TestPoliciesOfSetkeyThatAreNotGlobalOrNotWhole(t *testing.T) {
	out := "0.0.0.0/0[any] 0.0.0.0/0[any] any\n\tout ipsec\n\tesp/tunnel/203.0.113.1-198.51.100.2/unique:5\n" +
		"\tspid=7 seq=1 pid=0 scope=ifnet ifname=ipsec1\n\trefcnt=1\n" +
		"10.0.0.0/24[any] 10.1.0.0/24[any] icmp6\n\tout none\n\tspid=8 seq=0 pid=0 scope=global\n" +
		"10.0.0.0/24[500] 10.1.0.0/24[any] any\n\tout none\n" +
		"what[any] 10.1.0.0/24[any] any\n\tout none\n"
	want := []Policy{
		{Src: netip.MustParsePrefix("10.0.0.0/24"), Dst: netip.MustParsePrefix("10.1.0.0/24"), Through: true},
		{Src: netip.MustParsePrefix("10.0.0.0/24"), Dst: netip.MustParsePrefix("10.1.0.0/24"), Through: true},
		{Dst: netip.MustParsePrefix("10.1.0.0/24"), Through: true},
	}
	if got := policiesOf(out); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestPoliciesThatCouldNotBeReadSaySo(t *testing.T) {
	e := testEnv()
	e.IPsec = []Policy{unreadPolicies}
	if got := e.Route(fwsim.Packet{In: "igb1", Proto: 6, Src: fwsim.Endpoint{Addr: netip.MustParseAddr("192.168.1.5")},
		Dst: fwsim.Endpoint{Addr: netip.MustParseAddr("8.8.8.8")}}); got != (fwsim.Route{Why: "ipsec_unread"}) {
		t.Errorf("got %+v, want ipsec_unread", got)
	}
}

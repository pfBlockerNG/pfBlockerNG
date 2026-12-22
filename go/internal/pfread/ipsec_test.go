package pfread

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
)

// setkey -DP lists the outbound policies in order. A route-based tunnel's (scope=ifnet) hold only what the routing table sends into its
// ipsec interface, so they are left out. A policy that names a protocol or a port, or whose address cannot be read, is partial: it may
// not hold a packet that its addresses hold.
func TestPoliciesOfSetkey(t *testing.T) {
	out := "192.168.1.0/24[any] 192.168.1.1[any] any\n\tout none\n\tspid=1 seq=3 pid=99 scope=global\n\trefcnt=1\n" +
		"192.168.1.0/24[any] 10.20.0.0/16[any] any\n\tout ipsec\n\tesp/tunnel/203.0.113.1-198.51.100.2/unique:1\n\tspid=2 seq=2 pid=99\n" +
		"10.20.0.0/16[any] 192.168.1.0/24[any] any\n\tin ipsec\n\tesp/tunnel/198.51.100.2-203.0.113.1/unique:1\n" +
		"0.0.0.0/0[any] 0.0.0.0/0[any] any\n\tout ipsec\n\tesp/tunnel/203.0.113.1-198.51.100.2/unique:5\n" +
		"\tspid=7 seq=1 pid=0 scope=ifnet ifname=ipsec1\n\trefcnt=1\n" +
		"fd00::/64[any] fd20::5[500] udp\n\tout discard\n" +
		"fe80::1%igb0[any] fe80::2%igb0[any] any\n\tout none\n" +
		"what[any] 10.0.0.0/8[any] any\n\tout ipsec\n"
	want := []Policy{
		{Src: netip.MustParsePrefix("192.168.1.0/24"), Dst: netip.MustParsePrefix("192.168.1.1/32"), Action: "none"},
		{Src: netip.MustParsePrefix("192.168.1.0/24"), Dst: netip.MustParsePrefix("10.20.0.0/16"), Action: "ipsec"},
		{Src: netip.MustParsePrefix("fd00::/64"), Dst: netip.MustParsePrefix("fd20::5/128"), Action: "discard", Partial: true},
		{Src: netip.MustParsePrefix("fe80::1/128"), Dst: netip.MustParsePrefix("fe80::2/128"), Action: "none"},
		{Dst: netip.MustParsePrefix("10.0.0.0/8"), Action: "ipsec", Partial: true},
	}
	if got := policiesOf(out); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
	if got := policiesOf("No SPD entries.\n"); got != nil {
		t.Errorf("no entries: got %+v", got)
	}
}

func TestIPsecPoliciesTakeTheRouteFromTheRoutingTable(t *testing.T) {
	lan, tun, far := netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("10.20.0.0/16"), netip.MustParsePrefix("10.30.0.0/16")
	e := testEnv()
	e.IPsec = []Policy{
		{Src: lan, Dst: netip.MustParsePrefix("10.20.5.0/24"), Action: "none"}, // a bypass before the tunnel's
		{Src: lan, Dst: netip.MustParsePrefix("10.20.6.0/24"), Action: "none", Partial: true},
		{Src: lan, Dst: tun, Action: "ipsec"},
		{Src: lan, Dst: far, Action: "ipsec", Partial: true},
		{Src: lan, Dst: netip.MustParsePrefix("10.40.0.0/16"), Action: "discard"},
		{Src: lan, Dst: netip.MustParsePrefix("10.50.0.0/16"), Action: "none", Partial: true}, // nothing after it
	}
	routed := func(dst string) fwsim.Route { return e.Lookup(netip.MustParseAddr(dst))[0] }
	for _, c := range []struct {
		src, dst string
		want     fwsim.Route
	}{
		{"192.168.1.5", "10.20.1.1", fwsim.Route{Why: "ipsec"}},
		{"192.168.1.5", "10.20.5.1", routed("10.20.5.1")},
		{"192.168.1.5", "10.20.6.1", fwsim.Route{Why: "ipsec_maybe"}}, // the bypass may not hold it, and the tunnel's does
		{"192.168.1.5", "10.30.1.1", fwsim.Route{Why: "ipsec_maybe"}},
		{"192.168.1.5", "10.40.1.1", fwsim.Route{ID: "ipsec/discard", Kind: fwsim.RouteNone}},
		{"192.168.1.5", "10.50.1.1", routed("10.50.1.1")}, // held or not, it bypasses IPsec
		{"192.168.2.5", "10.20.1.1", routed("10.20.1.1")},
		{"192.168.1.5", "192.168.1.1", fwsim.Route{ID: "local", Kind: fwsim.RouteLocal, Out: "igb1"}},
	} {
		p := fwsim.Packet{In: "igb1", Proto: 6, Src: fwsim.Endpoint{Addr: netip.MustParseAddr(c.src)}, Dst: fwsim.Endpoint{Addr: netip.MustParseAddr(c.dst)}}
		if got := e.Route(p); !slices.Equal(got, []fwsim.Route{c.want}) {
			t.Errorf("%s to %s: got %+v, want %+v", c.src, c.dst, got, c.want)
		}
	}
	e.IPsec = []Policy{unreadPolicies}
	if got := e.Route(fwsim.Packet{In: "igb1", Proto: 6, Src: fwsim.Endpoint{Addr: netip.MustParseAddr("192.168.2.5")},
		Dst: fwsim.Endpoint{Addr: netip.MustParseAddr("8.8.8.8")}}); !slices.Equal(got, []fwsim.Route{{Why: "ipsec_unread"}}) {
		t.Errorf("unread policies: got %+v, want ipsec_unread", got)
	}
}

package pfread

import (
	"net/netip"
	"reflect"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/pfnl"
)

// A tag that no loaded rule sets may come from pf's ether rules, which netlink does not list: Captive Portal tags there the clients it
// let in.
func TestATagThatNoRuleSetsIsOfUnknownEffect(t *testing.T) {
	l := &Loaded{Rules: map[uint8][]pfnl.Rule{
		pfnl.Filter: {
			{Nr: 0, Action: drop, Dir: in, Quick: true, Iface: "igb1", Tagged: "cpzoneid_2_auth", TaggedNot: true},
			{Nr: 1, Action: pass, Dir: in, Tagged: "PFREFLECT"},
			{Nr: 2, Action: match, Dir: in, Tag: "dhcpin"},
			{Nr: 3, Action: pass, Dir: in, Tagged: "dhcpin"},
		},
		pfnl.RDR: {{Nr: 0, Action: pfnl.RDR, Family: inet, Tag: "PFREFLECT", Tagged: "cpzoneid_2_rdr",
			RDR: pfnl.Pool{Targets: []pfnl.Target{{Addr: net("192.168.1.10/32")}}}}},
	}}
	rs := Convert(l)
	var got []string
	for _, r := range append(rs.Ingress[0].Rules, rs.Ingress[2].Rules...) {
		got = append(got, r.ID+"="+r.Unknown)
	}
	if want := []string{"rdr/0=tag", "filter/0=tag", "filter/1=", "filter/2=", "filter/3="}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// pfSense's reflection through a proxy sends the connection to its own loopback, where a proxy opens another.
func TestAPortForwardToTheLoopbackIsAProxys(t *testing.T) {
	for _, to := range []string{"127.0.0.1/32", "::1/128"} {
		family := uint8(inet)
		if to == "::1/128" {
			family = inet6
		}
		l := &Loaded{Rules: map[uint8][]pfnl.Rule{pfnl.RDR: {{Action: pfnl.RDR, Family: family, Proto: tcp,
			RDR: pfnl.Pool{Targets: []pfnl.Target{{Addr: net(to)}}, Ports: [2]uint16{19000}}}}}}
		if got := Convert(l).Ingress[0].Rules; len(got) != 1 || got[0].Unknown != "proxy" {
			t.Errorf("rdr to %s: %+v, want unknown proxy", to, got)
		}
	}
}

func TestPoliciesOfSetkey(t *testing.T) {
	out := "192.168.1.0/24[any] 192.168.1.1[any] any\n\tout none\n\tspid=1 seq=3 pid=99 scope=global\n\trefcnt=1\n" +
		"192.168.1.0/24[any] 10.20.0.0/16[any] any\n\tout ipsec\n\tesp/tunnel/203.0.113.1-198.51.100.2/unique:1\n\tspid=2 seq=2 pid=99\n" +
		"10.20.0.0/16[any] 192.168.1.0/24[any] any\n\tin ipsec\n\tesp/tunnel/198.51.100.2-203.0.113.1/unique:1\n" +
		"fd00::/64[any] fd20::5[500] udp\n\tout discard\n"
	want := []Policy{
		{Src: netip.MustParsePrefix("192.168.1.0/24"), Dst: netip.MustParsePrefix("192.168.1.1/32")},
		{Src: netip.MustParsePrefix("192.168.1.0/24"), Dst: netip.MustParsePrefix("10.20.0.0/16"), Through: true},
		{Src: netip.MustParsePrefix("fd00::/64"), Dst: netip.MustParsePrefix("fd20::5/128"), Through: true},
	}
	if got := policiesOf(out); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if got := policiesOf("No SPD entries.\n"); got != nil {
		t.Errorf("no entries: got %+v", got)
	}
	if got := policiesOf("what[any] 10.0.0.0/8[any] any\n\tout ipsec\n"); !reflect.DeepEqual(got, []Policy{{Dst: netip.MustParsePrefix("10.0.0.0/8"), Through: true}}) {
		t.Errorf("an address it cannot read stands for any: got %+v", got)
	}
}

func TestAnIPsecPolicyTakesTheRouteFromTheRoutingTable(t *testing.T) {
	e := testEnv()
	e.IPsec = []Policy{
		{Src: netip.MustParsePrefix("192.168.1.0/24"), Dst: netip.MustParsePrefix("10.20.5.0/24")}, // a bypass before the tunnel's
		{Src: netip.MustParsePrefix("192.168.1.0/24"), Dst: netip.MustParsePrefix("10.20.0.0/16"), Through: true},
	}
	p := func(src, dst string) fwsim.Packet {
		return fwsim.Packet{In: "igb1", Proto: 6, Src: fwsim.Endpoint{Addr: netip.MustParseAddr(src)}, Dst: fwsim.Endpoint{Addr: netip.MustParseAddr(dst)}}
	}
	for _, c := range []struct {
		src, dst string
		want     fwsim.Route
	}{
		{"192.168.1.5", "10.20.1.1", fwsim.Route{Why: "ipsec"}},
		{"192.168.1.5", "10.20.5.1", e.Lookup(netip.MustParseAddr("10.20.5.1"))},
		{"192.168.2.5", "10.20.1.1", e.Lookup(netip.MustParseAddr("10.20.1.1"))},
		{"192.168.1.5", "192.168.1.1", fwsim.Route{ID: "local", Kind: fwsim.RouteLocal, Out: "igb1"}},
	} {
		if got := e.Route(p(c.src, c.dst)); got != c.want {
			t.Errorf("%s to %s: got %+v, want %+v", c.src, c.dst, got, c.want)
		}
	}
	e.IPsec = []Policy{{Through: true}} // the policies could not be read
	if got := e.Route(p("192.168.2.5", "8.8.8.8")); got != (fwsim.Route{Why: "ipsec"}) {
		t.Errorf("unread policies: got %+v", got)
	}
}

package pfread

import (
	"reflect"
	"testing"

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

// pfSense's reflection through a proxy sends the connection, tagged PFREFLECT, to its own loopback, where a proxy opens another.
func TestAPortForwardToTheLoopbackIsAProxys(t *testing.T) {
	for _, to := range []string{"127.0.0.1/32", "::1/128"} {
		family := uint8(inet)
		if to == "::1/128" {
			family = inet6
		}
		l := &Loaded{Rules: map[uint8][]pfnl.Rule{pfnl.RDR: {{Action: pfnl.RDR, Family: family, Proto: tcp, Tag: "PFREFLECT",
			RDR: pfnl.Pool{Targets: []pfnl.Target{{Addr: net(to)}}, Ports: pfnl.PortPair{First: 19000}}}}}}
		if got := Convert(l).Ingress[0].Rules; len(got) != 1 || got[0].Unknown != "proxy" {
			t.Errorf("rdr to %s: %+v, want unknown proxy", to, got)
		}
	}
}

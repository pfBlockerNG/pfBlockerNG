package pfread

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/pfnl"
)

func TestEdgesOfAddressesAndPools(t *testing.T) {
	iface := func(flags uint8) pfnl.Target {
		return pfnl.Target{Addr: pfnl.Addr{Type: 2, Name: "igb0", IfaceFlags: flags}}
	}
	two := map[string][]netip.Prefix{"igb0": pfx("203.0.113.1/24", "198.51.100.1/24")}
	for name, c := range map[string]struct {
		kind    uint8
		rule    pfnl.Rule
		unknown string
		to      []netip.Prefix
	}{
		"a range without a family": {pfnl.Filter, pfnl.Rule{Action: pass, Dir: in, Src: pfnl.Endpoint{Addr: pfnl.Addr{Type: 5}}}, "address", nil},
		"a pool type that pf lacks": {pfnl.NAT, pfnl.Rule{Action: pfnl.NAT, Family: inet,
			RDR: pfnl.Pool{Opts: 5, Targets: []pfnl.Target{{Addr: net("203.0.113.5/32")}}}}, "pool", nil},
		"a bitmask of an interface with two addresses": {pfnl.NAT, pfnl.Rule{Action: pfnl.NAT, Family: inet,
			RDR: pfnl.Pool{Opts: 1, Targets: []pfnl.Target{iface(1)}}}, "pool", nil},
		"the first address of an interface": {pfnl.NAT, pfnl.Rule{Action: pfnl.NAT, Family: inet,
			RDR: pfnl.Pool{Targets: []pfnl.Target{iface(8)}}}, "", pfx("203.0.113.1/32")},
		"the networks of an interface": {pfnl.NAT, pfnl.Rule{Action: pfnl.NAT, Family: inet,
			RDR: pfnl.Pool{Opts: 4, Targets: []pfnl.Target{iface(1)}}}, "", pfx("203.0.113.0/24", "198.51.100.0/24")},
		"a binat without a target": {pfnl.Binat, pfnl.Rule{Action: pfnl.Binat, Dir: out, Family: inet, Src: pfnl.Endpoint{Addr: net("10.0.0.0/24")}}, "pool", nil},
	} {
		rs := Convert(&Loaded{Rules: map[uint8][]pfnl.Rule{c.kind: {c.rule}}, Addrs: two})
		var got []fwsim.Rule
		for _, l := range append(rs.Ingress, rs.Egress...) {
			got = append(got, l.Rules...)
		}
		if len(got) != 1 || got[0].Unknown != c.unknown {
			t.Errorf("%s: %+v, want unknown %q", name, got, c.unknown)
			continue
		}
		if c.to != nil && (got[0].Translate == nil || !slices.Equal(got[0].Translate.To, c.to)) {
			t.Errorf("%s: %+v, want to %v", name, got[0].Translate, c.to)
		}
	}
}

func TestEdgesOfFilterRules(t *testing.T) {
	gw := []pfnl.Target{{Addr: net("192.0.2.1/32"), Iface: "igb0"}}
	for name, c := range map[string]struct {
		rule    pfnl.Rule
		unknown string
		match   fwsim.Match
	}{
		"not received on":           {pfnl.Rule{Action: pass, Dir: in, ReceivedOn: "igb1", ReceivedOnNot: true}, "", fwsim.Match{In: names(true, "igb1")}},
		"the code of an echo":       {pfnl.Rule{Action: pass, Dir: in, Proto: 1, ICMPType: 9, ICMPCode: 1}, "", fwsim.Match{Proto: []uint8{1}, ICMPType: []uint8{8}}},
		"a dup-to with a target":    {pfnl.Rule{Action: pass, Dir: in, Family: inet, RouteKind: 3, Route: pfnl.Pool{Targets: gw}}, "route", fwsim.Match{Family: 4}},
		"a match rule with a route": {pfnl.Rule{Action: match, Dir: in, Family: inet, RouteKind: 2, Route: pfnl.Pool{Targets: gw}}, "route", fwsim.Match{Family: 4}},
	} {
		got := Convert(&Loaded{Rules: map[uint8][]pfnl.Rule{pfnl.Filter: {c.rule}}}).Ingress[2].Rules
		if len(got) != 1 || got[0].Unknown != c.unknown || got[0].Gateways != nil || !reflect.DeepEqual(got[0].Match, c.match) {
			t.Errorf("%s: got %+v, want one rule of unknown %q, no gateways and %+v", name, got, c.unknown, c.match)
		}
	}
}

func TestBinatOfInterfaces(t *testing.T) {
	iface := pfnl.Addr{Type: 2, Name: "igb0"}
	for name, c := range map[string]struct {
		addrs   []netip.Prefix
		rule    pfnl.Rule
		unknown string
		to      []netip.Prefix
	}{
		"from an interface's network": {pfx("10.0.0.1/24"), pfnl.Rule{Action: pfnl.Binat, Dir: in, Family: inet, Src: pfnl.Endpoint{Addr: iface},
			RDR: pfnl.Pool{Targets: []pfnl.Target{{Addr: net("203.0.113.0/24")}}}}, "", pfx("10.0.0.1/32")},
		"from an interface's network, said so": {pfx("10.0.0.1/24"), pfnl.Rule{Action: pfnl.Binat, Dir: in, Family: inet,
			Src: pfnl.Endpoint{Addr: pfnl.Addr{Type: 2, Name: "igb0", IfaceFlags: 1}},
			RDR: pfnl.Pool{Targets: []pfnl.Target{{Addr: net("203.0.113.0/24")}}}}, "", pfx("10.0.0.0/24")},
		"to an interface's address": {pfx("203.0.113.9/24"), pfnl.Rule{Action: pfnl.Binat, Dir: out, Family: inet, Src: pfnl.Endpoint{Addr: net("10.0.0.0/24")},
			RDR: pfnl.Pool{Targets: []pfnl.Target{{Addr: iface}}}}, "", pfx("203.0.113.9/32")},
		"to an interface with two": {pfx("203.0.113.9/24", "198.51.100.9/24"), pfnl.Rule{Action: pfnl.Binat, Dir: out, Family: inet, Src: pfnl.Endpoint{Addr: net("10.0.0.0/24")},
			RDR: pfnl.Pool{Targets: []pfnl.Target{{Addr: iface}}}}, "pool", nil}, // pf takes its address only when it has one
		"with a route": {nil, pfnl.Rule{Action: pfnl.Binat, Dir: out, Family: inet, Src: pfnl.Endpoint{Addr: net("10.0.0.0/24")},
			RDR: pfnl.Pool{Targets: []pfnl.Target{{Addr: net("203.0.113.0/24")}}}, Route: pfnl.Pool{Targets: []pfnl.Target{{Addr: net("192.0.2.1/32")}}}}, "pool", nil},
	} {
		rs := Convert(&Loaded{Rules: map[uint8][]pfnl.Rule{pfnl.Binat: {c.rule}}, Addrs: map[string][]netip.Prefix{"igb0": c.addrs}})
		got := append(rs.Ingress[1].Rules, rs.Egress[0].Rules...)
		if len(got) != 1 || got[0].Unknown != c.unknown || c.to != nil && (got[0].Translate == nil || !slices.Equal(got[0].Translate.To, c.to)) {
			t.Errorf("%s: got %+v, want one rule of unknown %q to %v", name, got, c.unknown, c.to)
		}
	}
}

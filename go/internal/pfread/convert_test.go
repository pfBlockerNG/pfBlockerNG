package pfread

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/pfnl"
)

func ip(s string) [16]byte {
	var b [16]byte
	copy(b[:], netip.MustParseAddr(s).AsSlice())
	return b
}

// net is an address with a mask, as pf has it.
func net(s string) pfnl.Addr {
	p := netip.MustParsePrefix(s)
	var mask [16]byte
	for i := range p.Bits() {
		mask[i/8] |= 0x80 >> (i % 8)
	}
	return pfnl.Addr{Addr: ip(p.Addr().String()), Mask: mask}
}

func span(s string) fwsim.Addr {
	p := netip.MustParsePrefix(s)
	last := p.Addr().AsSlice()
	for i := p.Bits(); i < len(last)*8; i++ {
		last[i/8] |= 0x80 >> (i % 8)
	}
	l, _ := netip.AddrFromSlice(last)
	return fwsim.Addr{First: p.Addr(), Last: l}
}

func pr(first, last uint16) fwsim.Ports { return fwsim.Ports{First: first, Last: last} }

func set(name string) fwsim.Addr { return fwsim.Addr{Set: name} }

func names(not bool, n ...string) []fwsim.Names { return []fwsim.Names{{Not: not, Any: n}} }

func addrs(not bool, a ...fwsim.Addr) []fwsim.Addrs { return []fwsim.Addrs{{Not: not, Any: a}} }

func pfx(s ...string) (out []netip.Prefix) {
	for _, x := range s {
		out = append(out, netip.MustParsePrefix(x))
	}
	return out
}

func filterList(rules ...fwsim.Rule) fwsim.List {
	return fwsim.List{Kind: fwsim.Filter, Rules: rules, Default: fwsim.Pass, DefaultID: "filter/default"}
}

func natList(rules ...fwsim.Rule) fwsim.List {
	return fwsim.List{Kind: fwsim.Translation, Rules: rules}
}

// lists is the ruleset that pf's lists make, with the given filter rules and translations.
func lists(in, out []fwsim.Rule, rdr, binatIn, binatOut, nat []fwsim.Rule) *fwsim.Ruleset {
	return &fwsim.Ruleset{
		Ingress: []fwsim.List{natList(rdr...), natList(binatIn...), filterList(in...)},
		Egress:  []fwsim.List{natList(binatOut...), natList(nat...), filterList(out...)},
	}
}

func same(t *testing.T, name string, got, want *fwsim.Ruleset) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s:\n got %+v\nwant %+v", name, got, want)
	}
}

const (
	pass, drop, match = 0, 1, 12
	in, out           = 1, 2
	tcp, udp          = 6, 17
	inet, inet6       = 2, 28
)

func TestFilterRulesAreListedWhereTheyApply(t *testing.T) {
	l := &Loaded{
		Rules: map[uint8][]pfnl.Rule{pfnl.Filter: {
			{Nr: 0, Action: drop, Dir: in, Quick: true, Iface: "igb0", Family: inet, Src: pfnl.Endpoint{Addr: net("192.0.2.0/24")}},
			{Nr: 1, Action: pass, Dir: out, Iface: "lans", Proto: tcp, TCPFlags: 2, TCPFlagOf: 18, State: 1,
				Dst: pfnl.Endpoint{Addr: pfnl.Addr{Type: 3, Name: "pfB_Web"}, PortOp: 2, Ports: pfnl.PortPair{First: 443}}},
			{Nr: 2, Action: pass, Iface: "igb1", IfaceNot: true, Family: inet, Proto: udp,
				Src: pfnl.Endpoint{Addr: pfnl.Addr{Type: 2, Name: "igb1", IfaceFlags: 1}},
				Dst: pfnl.Endpoint{Addr: net("10.0.0.0/8"), Not: true, PortOp: 3, Ports: pfnl.PortPair{First: 53}}},
			{Nr: 3, Action: drop, Dir: in, Flags: 8, Proto: tcp},
			{Nr: 4, Action: drop, Dir: in, Flags: 4, Family: inet6, Proto: 58, ICMPType: 129},
			{Nr: 5, Action: match, Dir: in, Quick: true, Tagged: "seen", TaggedNot: true, Tag: "new", ReceivedOn: "lans"},
			{Nr: 6, Action: drop, Dir: out, Flags: 1, Proto: tcp, Labels: []string{"descr=x"}, Tracker: 17},
		}},
		Groups: map[string][]string{"lans": {"igb2", "igb3"}},
	}
	any2 := []fwsim.Ports{pr(1, 52), pr(54, 65535)}
	r2 := fwsim.Rule{ID: "filter/2", Action: fwsim.Pass, Match: fwsim.Match{Family: 4, Proto: []uint8{udp},
		Src: addrs(false, set("(igb1:network)")), Dst: addrs(true, span("10.0.0.0/8")), DstPort: any2}}
	r2in, r2out := r2, r2
	r2in.Match.In, r2out.Match.Out = names(true, "igb1"), names(true, "igb1")
	same(t, "filter", Convert(l), lists(
		[]fwsim.Rule{
			{ID: "filter/0", Action: fwsim.Drop, Final: true, Match: fwsim.Match{In: names(false, "igb0"), Family: 4, Src: addrs(false, span("192.0.2.0/24"))}},
			r2in,
			{ID: "filter/3", Action: fwsim.Reject, Reset: true, Match: fwsim.Match{Proto: []uint8{tcp}}},
			{ID: "filter/4", Action: fwsim.Drop, Match: fwsim.Match{Family: 6, Proto: []uint8{58}, ICMPType: []uint8{128}}},
			{ID: "filter/5", Final: true, SetTag: "new", Unknown: "tag", // no loaded rule sets "seen"
				Match: fwsim.Match{Tag: names(true, "seen"), In: names(false, "igb2", "igb3")}},
		},
		[]fwsim.Rule{
			{ID: "filter/1", Action: fwsim.Pass, Keeps: fwsim.KeepsEverywhere, Match: fwsim.Match{Out: names(false, "igb2", "igb3"), Proto: []uint8{tcp},
				Dst: addrs(false, set("<pfB_Web>")), DstPort: []fwsim.Ports{pr(443, 443)}}},
			r2out,
			{ID: "filter/6", Label: "x", Action: fwsim.Reject, Reset: true, Match: fwsim.Match{Proto: []uint8{tcp}}},
		},
		nil, nil, nil, nil))
}

func TestRulesThatCannotBeToldAreUnknown(t *testing.T) {
	withField := pfnl.Rule{Action: pass, Others: []uint16{24, 12}}
	limit := pfnl.Rule{Action: pass, Others: []uint16{15, 74}}
	for name, c := range map[string]struct {
		rule             pfnl.Rule
		unknown, assumes string
		gone             bool
	}{
		"a field":                         {rule: withField, unknown: "pf_field_24"},
		"a limit of states":               {rule: limit, assumes: "pf_limit"},
		"once":                            {rule: pfnl.Rule{Action: pass, Flags: 0x400000}, assumes: "once"},
		"expired":                         {rule: pfnl.Rule{Action: pass, Flags: 0x800000}, gone: true},
		"for fragments":                   {rule: pfnl.Rule{Action: pass, Flags: 2}, gone: true},
		"to another family":               {rule: pfnl.Rule{Action: pass, Flags: 0x200000}, unknown: "af_to"},
		"a quick anchor that holds rules": {rule: pfnl.Rule{Action: pass, Quick: true, AnchorCall: "openvpn/*"}, unknown: "anchor"},
		"an anchor that holds none":       {rule: pfnl.Rule{Action: pass, AnchorCall: "ipsec/*"}, gone: true},
		"flags that a SYN does not have":  {rule: pfnl.Rule{Action: pass, Proto: tcp, TCPFlags: 16, TCPFlagOf: 16}, gone: true},
		"flags of all protocols":          {rule: pfnl.Rule{Action: pass, TCPFlags: 16, TCPFlagOf: 16}, unknown: "tcp_flags"},
		"flags of UDP":                    {rule: pfnl.Rule{Action: pass, Proto: udp, TCPFlags: 16, TCPFlagOf: 16}},
		"an ICMP code":                    {rule: pfnl.Rule{Action: pass, Proto: 1, ICMPType: 4, ICMPCode: 2}, unknown: "icmp_code"},
		"another action":                  {rule: pfnl.Rule{Action: 11}, unknown: "action"},
		"a mask with holes":               {rule: pfnl.Rule{Action: pass, Family: inet, Src: pfnl.Endpoint{Addr: pfnl.Addr{Addr: ip("10.0.0.1"), Mask: ip("255.0.255.0")}}}, unknown: "address"},
		"an address without a family":     {rule: pfnl.Rule{Action: pass, Dst: pfnl.Endpoint{Addr: net("10.0.0.0/8")}}, unknown: "address"},
		"an address of another type":      {rule: pfnl.Rule{Action: pass, Dst: pfnl.Endpoint{Addr: pfnl.Addr{Type: 7}}}, unknown: "address"},
		"a port operator of another kind": {rule: pfnl.Rule{Action: pass, Proto: tcp, Dst: pfnl.Endpoint{PortOp: 10}}, unknown: "port"},
		"a match rule with a route":       {rule: pfnl.Rule{Action: match, RouteKind: 2, Route: pfnl.Pool{Targets: []pfnl.Target{{Addr: net("192.0.2.1/32"), Iface: "igb0"}}}}, unknown: "route"},
		"a fastroute":                     {rule: pfnl.Rule{Action: pass, RouteKind: 1}, unknown: "route"},
		"a dup-to":                        {rule: pfnl.Rule{Action: pass, RouteKind: 3}, unknown: "route"},
		"a route to an interface address": {rule: pfnl.Rule{Action: pass, Family: inet, RouteKind: 2, Route: pfnl.Pool{Targets: []pfnl.Target{{Addr: pfnl.Addr{Type: 2, Name: "igb0"}, Iface: "igb0"}}}}, unknown: "route"},
		"a route to no target":            {rule: pfnl.Rule{Action: pass, Family: inet, RouteKind: 2}, unknown: "route"},
		"a route without a family":        {rule: pfnl.Rule{Action: pass, RouteKind: 2, Route: pfnl.Pool{Targets: []pfnl.Target{{Addr: net("192.0.2.1/32"), Iface: "igb0"}}}}, unknown: "route"},
		"a route to a network":            {rule: pfnl.Rule{Action: pass, Family: inet, RouteKind: 2, Route: pfnl.Pool{Targets: []pfnl.Target{{Addr: net("192.0.2.0/24"), Iface: "igb0"}}}}, unknown: "route"},
		"a reply-to":                      {rule: pfnl.Rule{Action: pass, RouteKind: 4, Route: pfnl.Pool{Targets: []pfnl.Target{{Addr: net("192.0.2.1/32"), Iface: "igb0"}}}}},
		"a block with a route":            {rule: pfnl.Rule{Action: drop, RouteKind: 2, Route: pfnl.Pool{Targets: []pfnl.Target{{Addr: net("192.0.2.1/32"), Iface: "igb0"}}}}},
		"a translation of a filter rule":  {rule: pfnl.Rule{Action: match, NAT: pfnl.Pool{Targets: []pfnl.Target{{Addr: net("192.0.2.1/32")}}}}, unknown: "pool"},
		"a redirection of a filter rule":  {rule: pfnl.Rule{Action: match, RDR: pfnl.Pool{Targets: []pfnl.Target{{Addr: net("192.0.2.1/32")}}}}, unknown: "pool"},
	} {
		l := &Loaded{Rules: map[uint8][]pfnl.Rule{pfnl.Filter: {c.rule}}, Anchors: map[Anchor][]*pfnl.Ruleset{{pfnl.Filter, "openvpn/*"}: {{}}, {pfnl.NAT, "ipsec/*"}: {{}}}}
		rs := Convert(l)
		got := rs.Ingress[2].Rules
		if c.gone {
			if len(got) != 0 {
				t.Errorf("%s: %+v, want no rule", name, got)
			}
			continue
		}
		if len(got) != 1 || got[0].Unknown != c.unknown || got[0].Assumes != c.assumes {
			t.Errorf("%s: %+v, want unknown %q and assumes %q", name, got, c.unknown, c.assumes)
		}
		if _, err := fwsim.Simulate(rs, env{}, fwsim.Packet{In: "igb9", Proto: 50, Src: fwsim.Endpoint{Addr: netip.MustParseAddr("192.0.2.9")},
			Dst: fwsim.Endpoint{Addr: netip.MustParseAddr("192.0.2.8")}}); err != nil {
			t.Errorf("%s: a ruleset that cannot be: %v", name, err)
		}
	}
}

func TestPortOperators(t *testing.T) {
	for _, c := range []struct {
		op   uint8
		p    pfnl.PortPair
		want []fwsim.Ports
	}{
		{0, pfnl.PortPair{First: 80}, nil},
		{1, pfnl.PortPair{First: 1000, Last: 2000}, []fwsim.Ports{pr(1001, 1999)}},
		{1, pfnl.PortPair{First: 1000, Last: 1001}, []fwsim.Ports{}},
		{2, pfnl.PortPair{First: 80}, []fwsim.Ports{pr(80, 80)}},
		{2, pfnl.PortPair{First: 0}, []fwsim.Ports{}},
		{3, pfnl.PortPair{First: 80}, []fwsim.Ports{pr(1, 79), pr(81, 65535)}},
		{3, pfnl.PortPair{First: 1}, []fwsim.Ports{pr(2, 65535)}},
		{3, pfnl.PortPair{First: 65535}, []fwsim.Ports{pr(1, 65534)}},
		{4, pfnl.PortPair{First: 1024}, []fwsim.Ports{pr(1, 1023)}},
		{4, pfnl.PortPair{First: 1}, []fwsim.Ports{}},
		{5, pfnl.PortPair{First: 1024}, []fwsim.Ports{pr(1, 1024)}},
		{5, pfnl.PortPair{First: 0}, []fwsim.Ports{}},
		{6, pfnl.PortPair{First: 1024}, []fwsim.Ports{pr(1025, 65535)}},
		{6, pfnl.PortPair{First: 65535}, []fwsim.Ports{}},
		{7, pfnl.PortPair{First: 1024}, []fwsim.Ports{pr(1024, 65535)}},
		{8, pfnl.PortPair{First: 1000, Last: 2000}, []fwsim.Ports{pr(1, 999), pr(2001, 65535)}},
		{8, pfnl.PortPair{First: 1, Last: 65535}, []fwsim.Ports{}},
		{9, pfnl.PortPair{First: 1000, Last: 2000}, []fwsim.Ports{pr(1000, 2000)}},
		{9, pfnl.PortPair{First: 0, Last: 0}, []fwsim.Ports{}},
		{9, pfnl.PortPair{First: 2000, Last: 1000}, []fwsim.Ports{}},
	} {
		got, ok := ports(c.op, c.p)
		if !ok || !reflect.DeepEqual(got, c.want) {
			t.Errorf("operator %d %v: %v, %v; want %v", c.op, c.p, got, ok, c.want)
		}
	}
	if _, ok := ports(10, pfnl.PortPair{}); ok {
		t.Error("an operator that pf does not have")
	}
}

func TestAddressesOfRules(t *testing.T) {
	for name, c := range map[string]struct {
		family uint8
		e      pfnl.Endpoint
		want   []fwsim.Addrs
	}{
		"any":                  {inet, pfnl.Endpoint{}, nil},
		"any of both families": {0, pfnl.Endpoint{}, nil},
		"not any":              {inet, pfnl.Endpoint{Not: true}, []fwsim.Addrs{{}}},
		"a host":               {inet, pfnl.Endpoint{Addr: net("192.0.2.1/32")}, addrs(false, span("192.0.2.1/32"))},
		"a network of IPv6":    {inet6, pfnl.Endpoint{Addr: net("2001:db8::/32"), Not: true}, addrs(true, span("2001:db8::/32"))},
		"a range":              {inet, pfnl.Endpoint{Addr: pfnl.Addr{Type: 5, Addr: ip("10.0.0.5"), Mask: ip("10.0.0.9")}}, addrs(false, fwsim.Addr{First: netip.MustParseAddr("10.0.0.5"), Last: netip.MustParseAddr("10.0.0.9")})},
		"a range of IPv6":      {inet6, pfnl.Endpoint{Addr: pfnl.Addr{Type: 5, Addr: ip("2001:db8::5"), Mask: ip("2001:db8::9")}}, addrs(false, fwsim.Addr{First: netip.MustParseAddr("2001:db8::5"), Last: netip.MustParseAddr("2001:db8::9")})},
		"a table":              {0, pfnl.Endpoint{Addr: pfnl.Addr{Type: 3, Name: "bogons"}}, addrs(false, set("<bogons>"))},
		"an interface":         {inet, pfnl.Endpoint{Addr: pfnl.Addr{Type: 2, Name: "igb0"}}, addrs(false, set("(igb0)"))},
		"its broadcast":        {inet, pfnl.Endpoint{Addr: pfnl.Addr{Type: 2, Name: "igb0", IfaceFlags: 2}}, addrs(false, set("(igb0:broadcast)"))},
		"its peer":             {inet, pfnl.Endpoint{Addr: pfnl.Addr{Type: 2, Name: "ovpns1", IfaceFlags: 4}}, addrs(false, set("(ovpns1:peer)"))},
		"its network, first":   {inet, pfnl.Endpoint{Addr: pfnl.Addr{Type: 2, Name: "igb0", IfaceFlags: 1 | 8}, Not: true}, addrs(true, set("(igb0:network:0)"))},
		"the firewall":         {0, pfnl.Endpoint{Addr: pfnl.Addr{Type: 2, Name: "self"}}, addrs(false, set("(self)"))},
		"no route":             {inet, pfnl.Endpoint{Addr: pfnl.Addr{Type: 1}}, addrs(false, set("no-route"))},
		"a failed uRPF check":  {inet, pfnl.Endpoint{Addr: pfnl.Addr{Type: 4}}, addrs(false, set("urpf-failed"))},
		"none":                 {inet, pfnl.Endpoint{Addr: pfnl.Addr{Type: 6}}, []fwsim.Addrs{{}}},
		"not none":             {inet, pfnl.Endpoint{Addr: pfnl.Addr{Type: 6}, Not: true}, []fwsim.Addrs{{Not: true}}},
	} {
		rs := Convert(&Loaded{Rules: map[uint8][]pfnl.Rule{pfnl.Filter: {{Action: pass, Dir: in, Family: c.family, Src: c.e}}}})
		if got := rs.Ingress[2].Rules[0]; got.Unknown != "" || !reflect.DeepEqual(got.Match.Src, c.want) {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
}

func TestGatewaysOfRules(t *testing.T) {
	gw := func(iface, addr string) pfnl.Target { return pfnl.Target{Addr: net(addr + "/32"), Iface: iface} }
	route := func(iface, addr string) fwsim.Route {
		return fwsim.Route{ID: addr, Kind: fwsim.RouteForward, Out: iface, NextHop: netip.MustParseAddr(addr)}
	}
	l := &Loaded{Rules: map[uint8][]pfnl.Rule{pfnl.Filter: {
		{Nr: 0, Action: pass, Dir: in, Family: inet, RouteKind: 2, Route: pfnl.Pool{Opts: 4, Targets: []pfnl.Target{gw("igb0", "192.0.2.1"), gw("igb1", "198.51.100.1")}}},
		{Nr: 1, Action: pass, Dir: out, Family: inet, RouteKind: 2, Route: pfnl.Pool{Targets: []pfnl.Target{gw("igb1", "198.51.100.1"), gw("igb0", "192.0.2.1")}}},
	}}}
	same(t, "gateways", Convert(l), lists(
		[]fwsim.Rule{{ID: "filter/0", Action: fwsim.Pass, Match: fwsim.Match{Family: 4}, Gateways: []fwsim.Route{route("igb0", "192.0.2.1"), route("igb1", "198.51.100.1")}}},
		[]fwsim.Rule{{ID: "filter/1", Action: fwsim.Pass, Match: fwsim.Match{Family: 4}, Gateways: []fwsim.Route{route("igb1", "198.51.100.1")}}},
		nil, nil, nil, nil))
}

func TestTranslations(t *testing.T) {
	host := func(s string) pfnl.Target { return pfnl.Target{Addr: net(s)} }
	l := &Loaded{
		Rules: map[uint8][]pfnl.Rule{
			pfnl.NAT: {
				{Nr: 0, Action: 5, Proto: 112},
				{Nr: 1, Action: pfnl.NAT, AnchorCall: "natrules/*"},
				{Nr: 2, Action: pfnl.NAT, Iface: "igb0", Family: inet, Src: pfnl.Endpoint{Addr: net("192.168.1.0/24")},
					Dst: pfnl.Endpoint{PortOp: 2, Ports: pfnl.PortPair{First: 500}}, RDR: pfnl.Pool{Targets: []pfnl.Target{host("203.0.113.5/32")}}},
				{Nr: 3, Action: pfnl.NAT, Iface: "igb0", Family: inet, Src: pfnl.Endpoint{Addr: net("192.168.1.0/24")},
					RDR: pfnl.Pool{Ports: pfnl.PortPair{First: 1024, Last: 65535}, Targets: []pfnl.Target{host("203.0.113.5/32")}}},
				{Nr: 4, Action: pfnl.NAT, Iface: "igb0", Family: inet6, Proto: tcp, NatPass: true,
					RDR: pfnl.Pool{Opts: 4, Ports: pfnl.PortPair{First: 2000, Last: 0}, Targets: []pfnl.Target{{Addr: pfnl.Addr{Type: 2, Name: "igb0"}}}}},
				{Nr: 5, Action: pfnl.NAT, Family: inet, Proto: udp,
					RDR: pfnl.Pool{Opts: 1, Ports: pfnl.PortPair{First: 3000, Last: 2000}, Targets: []pfnl.Target{host("203.0.113.0/29")}}},
				{Nr: 6, Action: pfnl.NAT, Family: inet,
					RDR: pfnl.Pool{Opts: 4, Targets: []pfnl.Target{host("203.0.113.8/30"), host("203.0.113.20/32")}}},
				{Nr: 7, Action: pfnl.NAT, Family: inet, Proto: 132,
					RDR: pfnl.Pool{Opts: 2, Ports: pfnl.PortPair{First: 1024, Last: 65535}, Targets: []pfnl.Target{host("203.0.113.0/29")}}},
				{Nr: 8, Action: pfnl.NAT, Family: inet,
					RDR: pfnl.Pool{Targets: []pfnl.Target{host("203.0.113.0/29"), host("203.0.113.20/32")}}},
			},
			pfnl.RDR: {
				{Nr: 0, Action: 9, Proto: 112},
				{Nr: 1, Action: pfnl.RDR, Iface: "igb0", Family: inet, Proto: tcp, Dst: pfnl.Endpoint{Addr: pfnl.Addr{Type: 2, Name: "igb0"}, PortOp: 9, Ports: pfnl.PortPair{First: 8000, Last: 8009}},
					RDR: pfnl.Pool{Ports: pfnl.PortPair{First: 9000, Last: 9004}, Targets: []pfnl.Target{host("10.0.0.5/32")}}},
				{Nr: 2, Action: pfnl.RDR, Iface: "igb0", Family: inet, Dst: pfnl.Endpoint{PortOp: 2, Ports: pfnl.PortPair{First: 443}},
					RDR: pfnl.Pool{Ports: pfnl.PortPair{First: 8443, Last: 0}, Targets: []pfnl.Target{host("10.0.0.6/32")}}},
				{Nr: 3, Action: pfnl.RDR, Dir: out, Family: inet, Tag: "fwd", RDR: pfnl.Pool{Targets: []pfnl.Target{host("10.0.0.7/32")}}},
				{Nr: 4, Action: pfnl.RDR, Family: inet6, RDR: pfnl.Pool{Opts: 1, Targets: []pfnl.Target{host("2001:db8:1::/48")}}},
			},
			pfnl.Binat: {
				{Nr: 0, Action: pfnl.Binat, Iface: "igb0", Family: inet, Src: pfnl.Endpoint{Addr: net("10.0.1.0/24")}, Dst: pfnl.Endpoint{Addr: net("198.51.100.0/24"), PortOp: 2, Ports: pfnl.PortPair{First: 22}},
					RDR: pfnl.Pool{Targets: []pfnl.Target{host("203.0.113.0/24")}}},
				{Nr: 1, Action: 7, Iface: "igb1"},
			},
		},
		Addrs: map[string][]netip.Prefix{"igb0": pfx("203.0.113.1/24", "2001:db8::1/64", "2001:db8:5::1/64")},
	}
	src4 := addrs(false, span("192.168.1.0/24"))
	rdr1 := fwsim.Rule{ID: "rdr/1", Final: true, Match: fwsim.Match{In: names(false, "igb0"), Family: 4, Proto: []uint8{tcp},
		Dst: addrs(false, set("(igb0)")), DstPort: []fwsim.Ports{pr(8000, 8009)}},
		Translate: &fwsim.Rewrite{To: pfx("10.0.0.5/32"), Port: pr(9000, 9004), PortFrom: 8000}}
	rdr2 := fwsim.Rule{ID: "rdr/2", Final: true, Match: fwsim.Match{In: names(false, "igb0"), Family: 4, DstPort: []fwsim.Ports{pr(443, 443)}},
		Translate: &fwsim.Rewrite{To: pfx("10.0.0.6/32"), Port: pr(8443, 8443)}}
	rdr2sctp := rdr2
	rdr2sctp.Match.Proto, rdr2sctp.Translate = []uint8{132}, &fwsim.Rewrite{To: pfx("10.0.0.6/32")}
	same(t, "translations", Convert(l), lists(nil, nil,
		[]fwsim.Rule{
			{ID: "rdr/0", Final: true, Match: fwsim.Match{Proto: []uint8{112}}},
			rdr1, rdr2sctp, rdr2,
			{ID: "rdr/4", Final: true, Match: fwsim.Match{Family: 6}, Translate: &fwsim.Rewrite{To: pfx("2001:db8:1::/48"), KeepHost: true}},
		},
		[]fwsim.Rule{
			{ID: "binat/0", Final: true, Match: fwsim.Match{In: names(false, "igb0"), Family: 4, Src: addrs(false, span("198.51.100.0/24")),
				SrcPort: []fwsim.Ports{pr(22, 22)}, Dst: addrs(false, span("203.0.113.0/24"))},
				Translate: &fwsim.Rewrite{To: pfx("10.0.1.0/24"), KeepHost: true}},
			{ID: "binat/1", Final: true, Match: fwsim.Match{In: names(false, "igb1")}},
		},
		[]fwsim.Rule{
			{ID: "binat/0", Final: true, Match: fwsim.Match{Out: names(false, "igb0"), Family: 4, Src: addrs(false, span("10.0.1.0/24")),
				Dst: addrs(false, span("198.51.100.0/24")), DstPort: []fwsim.Ports{pr(22, 22)}},
				Translate: &fwsim.Rewrite{To: pfx("203.0.113.0/24"), KeepHost: true}},
			{ID: "binat/1", Final: true, Match: fwsim.Match{Out: names(false, "igb1")}},
		},
		[]fwsim.Rule{
			{ID: "nat/0", Final: true, Match: fwsim.Match{Proto: []uint8{112}}},
			{ID: "nat/2", Final: true, Match: fwsim.Match{Out: names(false, "igb0"), Family: 4, Src: src4, DstPort: []fwsim.Ports{pr(500, 500)}},
				Translate: &fwsim.Rewrite{To: pfx("203.0.113.5/32")}},
			{ID: "nat/3", Final: true, Match: fwsim.Match{Out: names(false, "igb0"), Family: 4, Src: src4, Proto: []uint8{132}},
				Translate: &fwsim.Rewrite{To: pfx("203.0.113.5/32")}},
			{ID: "nat/3", Final: true, Match: fwsim.Match{Out: names(false, "igb0"), Family: 4, Src: src4},
				Translate: &fwsim.Rewrite{To: pfx("203.0.113.5/32"), Port: pr(1024, 65535)}},
			{ID: "nat/4", Final: true, SkipFilter: true, Match: fwsim.Match{Out: names(false, "igb0"), Family: 6, Proto: []uint8{tcp}},
				Translate: &fwsim.Rewrite{To: pfx("2001:db8::1/128", "2001:db8:5::1/128"), Port: pr(2000, 2000)}},
			{ID: "nat/5", Final: true, Match: fwsim.Match{Family: 4, Proto: []uint8{udp}},
				Translate: &fwsim.Rewrite{To: pfx("203.0.113.0/29"), KeepHost: true, Port: pr(2000, 3000)}},
			{ID: "nat/6", Final: true, Match: fwsim.Match{Family: 4}, Translate: &fwsim.Rewrite{To: pfx("203.0.113.8/30", "203.0.113.20/32")}},
			{ID: "nat/7", Final: true, Match: fwsim.Match{Family: 4, Proto: []uint8{132}}, Translate: &fwsim.Rewrite{To: pfx("203.0.113.0/29")}},
			{ID: "nat/8", Final: true, Match: fwsim.Match{Family: 4}, Translate: &fwsim.Rewrite{To: pfx("203.0.113.0/32")}},
		}))
}

func TestTranslationsThatCannotBeToldAreUnknown(t *testing.T) {
	host := pfnl.Target{Addr: net("203.0.113.5/32")}
	for name, c := range map[string]struct {
		kind    uint8
		rule    pfnl.Rule
		unknown string
	}{
		"a table":                    {pfnl.NAT, pfnl.Rule{Action: pfnl.NAT, Family: inet, RDR: pfnl.Pool{Opts: 4, Targets: []pfnl.Target{{Addr: pfnl.Addr{Type: 3, Name: "pool"}}}}}, "pool"},
		"no targets":                 {pfnl.NAT, pfnl.Rule{Action: pfnl.NAT, Family: inet}, "pool"},
		"no family":                  {pfnl.NAT, pfnl.Rule{Action: pfnl.NAT, RDR: pfnl.Pool{Targets: []pfnl.Target{host}}}, "pool"},
		"another family":             {pfnl.NAT, pfnl.Rule{Action: pfnl.NAT, Family: inet6, RDR: pfnl.Pool{Targets: []pfnl.Target{{Addr: host.Addr, Family: inet}}}}, "pool"},
		"an interface without one":   {pfnl.NAT, pfnl.Rule{Action: pfnl.NAT, Family: inet, RDR: pfnl.Pool{Targets: []pfnl.Target{{Addr: pfnl.Addr{Type: 2, Name: "igb7"}}}}}, "pool"},
		"a mask with holes":          {pfnl.NAT, pfnl.Rule{Action: pfnl.NAT, Family: inet, RDR: pfnl.Pool{Targets: []pfnl.Target{{Addr: pfnl.Addr{Addr: ip("10.0.0.1"), Mask: ip("255.0.255.0")}}}}}, "pool"},
		"MAP-E":                      {pfnl.NAT, pfnl.Rule{Action: pfnl.NAT, Family: inet, RDR: pfnl.Pool{MapE: true, Targets: []pfnl.Target{host}}}, "map_e"},
		"a second pool":              {pfnl.NAT, pfnl.Rule{Action: pfnl.NAT, Family: inet, RDR: pfnl.Pool{Targets: []pfnl.Target{host}}, NAT: pfnl.Pool{Targets: []pfnl.Target{host}}}, "pool"},
		"a field":                    {pfnl.NAT, pfnl.Rule{Action: pfnl.NAT, Family: inet, RDR: pfnl.Pool{Targets: []pfnl.Target{host}}, Others: []uint16{13}}, "pf_field_13"},
		"an anchor on one interface": {pfnl.RDR, pfnl.Rule{Action: pfnl.RDR, Iface: "igb0", AnchorCall: "tftp-proxy/*"}, "anchor"},
		"a port range from no port":  {pfnl.RDR, pfnl.Rule{Action: pfnl.RDR, Family: inet, Proto: tcp, RDR: pfnl.Pool{Ports: pfnl.PortPair{First: 80, Last: 90}, Targets: []pfnl.Target{host}}}, "port"},
		"an interface for binat":     {pfnl.Binat, pfnl.Rule{Action: pfnl.Binat, Family: inet, Src: pfnl.Endpoint{Addr: pfnl.Addr{Type: 2, Name: "igb7"}}, RDR: pfnl.Pool{Targets: []pfnl.Target{host}}}, "pool"},
		"another action":             {pfnl.NAT, pfnl.Rule{Action: pass}, "action"},
	} {
		rs := Convert(&Loaded{Rules: map[uint8][]pfnl.Rule{c.kind: {c.rule}}, Anchors: map[Anchor][]*pfnl.Ruleset{{pfnl.RDR, "tftp-proxy/*"}: {{}}}})
		var got []fwsim.Rule
		for _, l := range append(rs.Ingress[:2:2], rs.Egress[:2]...) {
			got = append(got, l.Rules...)
		}
		if len(got) == 0 {
			t.Errorf("%s: no rule", name)
		}
		for _, r := range got {
			if r.Unknown != c.unknown || r.Translate != nil {
				t.Errorf("%s: %+v, want unknown %q", name, r, c.unknown)
			}
		}
	}
}

// env answers as a firewall with a LAN and a WAN would.
type env struct{}

func (env) Holds(set string, a netip.Addr, _ string) fwsim.Holding {
	nets := map[string]string{"<LAN__NETWORK>": "192.168.1.0/24", "(vtnet0)": "10.10.0.10/32", "(vtnet1)": "192.168.1.1/32"}
	if p, ok := nets[set]; ok && netip.MustParsePrefix(p).Contains(a) {
		return fwsim.Holding{Is: fwsim.Yes}
	}
	return fwsim.Holding{Is: fwsim.No}
}

func (env) Route(p fwsim.Packet) []fwsim.Route {
	if netip.MustParsePrefix("192.168.1.0/24").Contains(p.Dst.Addr) {
		return []fwsim.Route{{ID: "lan", Kind: fwsim.RouteForward, Out: "vtnet1"}}
	}
	return []fwsim.Route{{ID: "default", Kind: fwsim.RouteForward, Out: "vtnet0", NextHop: netip.MustParseAddr("10.10.0.1")}}
}

// The rules of the staging firewall, in part, as pf has them.
func TestAConnectionThroughTheStagingFirewall(t *testing.T) {
	lan := pfnl.Endpoint{Addr: pfnl.Addr{Type: 3, Name: "LAN__NETWORK"}}
	l := &Loaded{
		Rules: map[uint8][]pfnl.Rule{
			pfnl.Filter: {
				{Nr: 0, Action: pass, AnchorCall: "openvpn/*"},
				{Nr: 1, Action: drop, Dir: in, Quick: true, Family: inet, Src: pfnl.Endpoint{Addr: net("169.254.0.0/16")}},
				{Nr: 2, Action: drop, Dir: in, Family: inet},
				{Nr: 3, Action: drop, Dir: out, Family: inet},
				{Nr: 4, Action: pass, Dir: out, Family: inet, TCPFlags: 2, TCPFlagOf: 18, State: 1, Labels: []string{"let out anything IPv4 from firewall host itself"}},
				{Nr: 5, Action: pass, Dir: in, Quick: true, Iface: "vtnet1", Family: inet, Proto: tcp, TCPFlags: 2, TCPFlagOf: 18, State: 1,
					Src: lan, Labels: []string{"USER_RULE: Default allow LAN to any rule"}, Tracker: 1770000001},
				{Nr: 6, Action: pass, Dir: in, Quick: true, Iface: "vtnet0", Family: inet, Proto: tcp, TCPFlags: 2, TCPFlagOf: 18,
					Dst: pfnl.Endpoint{Addr: net("192.168.1.20/32"), PortOp: 2, Ports: pfnl.PortPair{First: 22}}, Tracker: 1770000002},
			},
			pfnl.NAT: {
				{Nr: 0, Action: pfnl.NAT, AnchorCall: "natrules/*"},
				{Nr: 1, Action: pfnl.NAT, Iface: "vtnet0", Family: inet, Src: lan, Dst: pfnl.Endpoint{PortOp: 2, Ports: pfnl.PortPair{First: 500}},
					RDR: pfnl.Pool{Targets: []pfnl.Target{{Addr: net("10.10.0.10/32")}}}},
				{Nr: 2, Action: pfnl.NAT, Iface: "vtnet0", Family: inet, Src: lan,
					RDR: pfnl.Pool{Ports: pfnl.PortPair{First: 1024, Last: 65535}, Targets: []pfnl.Target{{Addr: net("10.10.0.10/32")}}}},
			},
			pfnl.RDR: {
				{Nr: 0, Action: pfnl.RDR, Iface: "vtnet0", Family: inet, Proto: tcp, Dst: pfnl.Endpoint{Addr: pfnl.Addr{Type: 2, Name: "vtnet0"}, PortOp: 2, Ports: pfnl.PortPair{First: 2222}},
					RDR: pfnl.Pool{Ports: pfnl.PortPair{First: 22, Last: 0}, Targets: []pfnl.Target{{Addr: net("192.168.1.20/32")}}}},
			},
		},
		Anchors: map[Anchor][]*pfnl.Ruleset{},
		Addrs:   map[string][]netip.Prefix{"vtnet0": pfx("10.10.0.10/24"), "vtnet1": pfx("192.168.1.1/24")},
	}
	rs := Convert(l)
	at := func(a string, port uint16) fwsim.Endpoint {
		return fwsim.Endpoint{Addr: netip.MustParseAddr(a), Port: pr(port, port)}
	}

	out, err := fwsim.Simulate(rs, env{}, fwsim.Packet{In: "vtnet1", Proto: tcp, Src: at("192.168.1.50", 40000), Dst: at("198.51.100.7", 443)})
	if err != nil {
		t.Fatal(err)
	}
	if out.Verdict != fwsim.Passed || out.After.Src.Addr != netip.MustParseAddr("10.10.0.10") || out.After.Src.Port != (pr(1024, 65535)) {
		t.Errorf("from the LAN out: %+v", out)
	}
	ids := map[string]bool{}
	for _, s := range out.Steps {
		ids[s.Rule] = true
	}
	if !ids["filter/5"] || !ids["nat/2"] || !ids["filter/4"] {
		t.Errorf("from the LAN out, the rules that decided: %+v", out.Steps)
	}

	fwd, err := fwsim.Simulate(rs, env{}, fwsim.Packet{In: "vtnet0", Proto: tcp, Src: at("198.51.100.7", 40000), Dst: at("10.10.0.10", 2222)})
	if err != nil {
		t.Fatal(err)
	}
	if fwd.Verdict != fwsim.Passed || fwd.After.Dst.Addr != netip.MustParseAddr("192.168.1.20") || fwd.After.Dst.Port != (pr(22, 22)) {
		t.Errorf("a forwarded port: %+v", fwd)
	}

	ike, err := fwsim.Simulate(rs, env{}, fwsim.Packet{In: "vtnet1", Proto: udp, Src: at("192.168.1.50", 500), Dst: at("198.51.100.7", 500)})
	if err != nil {
		t.Fatal(err)
	}
	if ike.Verdict != fwsim.Blocked || ike.After.Src.Addr != netip.MustParseAddr("192.168.1.50") || ike.After.Src.Port != (pr(500, 500)) {
		t.Errorf("UDP from the LAN, which no rule passes: %+v", ike)
	}

	l.Anchors[Anchor{pfnl.Filter, "openvpn/*"}] = []*pfnl.Ruleset{{Anchor: "openvpn/ovpns1", Rules: []pfnl.Rule{
		{Nr: 0, Action: pass, Dir: in, Quick: true, Iface: "ovpns1", Family: inet, Proto: tcp, Dst: pfnl.Endpoint{Addr: net("192.168.1.20/32")}},
	}}}
	vpn, err := fwsim.Simulate(Convert(l), env{}, fwsim.Packet{In: "ovpns1", Proto: tcp, Src: at("10.8.0.2", 40000), Dst: at("192.168.1.20", 22)})
	if err != nil {
		t.Fatal(err)
	}
	if vpn.Verdict != fwsim.Passed || !slices.ContainsFunc(vpn.Steps, func(s fwsim.Step) bool { return s.Rule == "filter/openvpn/ovpns1/0" }) {
		t.Errorf("a VPN client that a rule in an anchor lets in: %+v", vpn)
	}
}

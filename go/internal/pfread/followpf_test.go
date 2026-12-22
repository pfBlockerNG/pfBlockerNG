package pfread

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/pfnl"
)

func packetTo(proto uint8, dst string, port uint16) fwsim.Packet {
	p := fwsim.Packet{In: "igb1", Proto: proto, Src: fwsim.Endpoint{Addr: netip.MustParseAddr("192.168.1.5")},
		Dst: fwsim.Endpoint{Addr: netip.MustParseAddr(dst)}}
	if port != 0 {
		p.Src.Port, p.Dst.Port = pr(40000, 40000), pr(port, port)
	}
	if proto == 1 {
		p.ICMPType = 8 // an echo request
	}
	return p
}

// Captive Portal's rdr asks for a tag that its ether rules set: the answer stops at that rule, unknown, where pf may redirect.
func TestARuleThatAsksForATagNoRuleSetsStopsTheAnswer(t *testing.T) {
	l := &Loaded{Rules: map[uint8][]pfnl.Rule{pfnl.RDR: {{Nr: 0, Action: pfnl.RDR, Family: inet, Proto: tcp, Tagged: "cpzoneid_2_rdr",
		Dst: pfnl.Endpoint{PortOp: 2, Ports: [2]uint16{80}}, RDR: pfnl.Pool{Targets: []pfnl.Target{{Addr: net("192.168.1.1/32")}}, Ports: [2]uint16{8002}}}}}}
	res, err := fwsim.Simulate(Convert(l), testEnv(), packetTo(tcp, "198.51.100.9", 80))
	if err != nil || res.Verdict != fwsim.VerdictUnknown || len(res.Steps) == 0 || res.Steps[0].Rule != "rdr/0" || res.Steps[0].Why != "tag" {
		t.Errorf("got %+v, %v, want unknown at rdr/0 for its tag", res, err)
	}
}

// A rule with two reasons keeps the first.
func TestARuleOfAnUnknownTagAndAnICMPCodeSaysTheTag(t *testing.T) {
	l := &Loaded{Rules: map[uint8][]pfnl.Rule{pfnl.Filter: {{Action: pass, Dir: in, Proto: 1, ICMPType: 9, ICMPCode: 2, Tagged: "x", TaggedNot: true}}}}
	if got := Convert(l).Ingress[2].Rules; len(got) != 1 || got[0].Unknown != "tag" {
		t.Errorf("got %+v, want unknown tag", got)
	}
}

// Netgate's recipe redirects the clients' DNS to the firewall's own resolver on 127.0.0.1; only pfSense's reflection tags PFREFLECT
// and hands the connection to a proxy.
func TestAPortForwardToTheLoopbackIsTheFirewallsUnlessItReflects(t *testing.T) {
	l := &Loaded{Rules: map[uint8][]pfnl.Rule{pfnl.RDR: {{Action: pfnl.RDR, Family: inet, Proto: udp,
		Dst: pfnl.Endpoint{PortOp: 2, Ports: [2]uint16{53}}, RDR: pfnl.Pool{Targets: []pfnl.Target{{Addr: net("127.0.0.1/32")}}, Ports: [2]uint16{53}}}}}}
	got := Convert(l).Ingress[0].Rules
	if len(got) != 1 || got[0].Unknown != "" || got[0].Translate == nil || !slices.Equal(got[0].Translate.To, pfx("127.0.0.1/32")) {
		t.Errorf("got %+v, want a redirect to 127.0.0.1", got)
	}
}

// pfSense's outbound NAT may reuse a UDP mapping of the same source with endpoint-independent: the answer is for a source without one.
func TestEndpointIndependentNATIsForASourceWithoutAMapping(t *testing.T) {
	for _, c := range []struct {
		proto uint8
		want  string
	}{{udp, "endpoint_independent"}, {tcp, ""}} { // all protocols: TestEndpointIndependentIsAssumedForUDPAlone
		l := &Loaded{Rules: map[uint8][]pfnl.Rule{pfnl.NAT: {{Action: pfnl.NAT, Family: inet, Proto: c.proto,
			RDR: pfnl.Pool{Targets: []pfnl.Target{{Addr: net("203.0.113.1/32")}}, Opts: 0x40}}}}}
		var got []string
		for _, r := range Convert(l).Egress[1].Rules {
			got = append(got, r.Assumes)
		}
		if len(got) == 0 || got[len(got)-1] != c.want || got[0] != c.want {
			t.Errorf("proto %d: assumes %q, want %q", c.proto, got, c.want)
		}
	}
}

// pf takes a target's :peer or :broadcast address, which the interfaces' listing does not give.
func TestATargetOfAPeerOrBroadcastIsUnknown(t *testing.T) {
	for _, flag := range []uint8{2, 4} {
		l := &Loaded{Addrs: map[string][]netip.Prefix{"ovpnc1": pfx("10.8.0.2/32")}, Rules: map[uint8][]pfnl.Rule{pfnl.RDR: {{Action: pfnl.RDR,
			Family: inet, RDR: pfnl.Pool{Targets: []pfnl.Target{{Addr: pfnl.Addr{Type: 2, Name: "ovpnc1", IfaceFlags: flag}}}}}}}}
		if got := Convert(l).Ingress[0].Rules; len(got) != 1 || got[0].Unknown != "pool" {
			t.Errorf("flag %d: got %+v, want unknown pool", flag, got)
		}
	}
}

// pf_routable takes an IPv6 address with a scope, as a link-local one, as routable before it asks the routing table.
func TestALinkLocalAddressIsRoutable(t *testing.T) {
	e := testEnv()
	e.Lookup = func(netip.Addr) fwsim.Route { return fwsim.Route{ID: "route/none", Kind: fwsim.RouteNone} }
	for _, set := range []string{"no-route", "urpf-failed"} {
		if got := e.Holds(set, netip.MustParseAddr("fe80::5"), "igb1"); got.Is != fwsim.No {
			t.Errorf("%s fe80::5: got %+v, want No", set, got)
		}
	}
}

// pf_routable without an interface takes any route, a reject or blackhole one too: no-route is an address without one.
func TestNoRouteIsAnAddressWithoutAnyRoute(t *testing.T) {
	e := testEnv()
	e.Lookup = func(a netip.Addr) fwsim.Route {
		if a == netip.MustParseAddr("198.18.0.1") {
			return fwsim.Route{ID: "route/198.18.0.0/15", Kind: fwsim.RouteNone} // a blackhole
		}
		return fwsim.Route{ID: "route/none", Kind: fwsim.RouteNone}
	}
	if got := e.Holds("no-route", netip.MustParseAddr("198.18.0.1"), ""); got.Is != fwsim.No {
		t.Errorf("blackhole: got %+v, want No", got)
	}
	if got := e.Holds("no-route", netip.MustParseAddr("198.19.0.1"), ""); got.Is != fwsim.Yes {
		t.Errorf("no route: got %+v, want Yes", got)
	}
}

// pf_return answers ICMP with nothing: block return drops a ping.
func TestBlockReturnDropsICMP(t *testing.T) {
	for _, proto := range []uint8{0, 1} {
		l := &Loaded{Rules: map[uint8][]pfnl.Rule{pfnl.Filter: {{Action: drop, Dir: in, Quick: true, Proto: proto, Flags: returnBoth}}}}
		rs := Convert(l)
		if res, err := fwsim.Simulate(rs, testEnv(), packetTo(1, "198.51.100.9", 0)); err != nil || res.Verdict != fwsim.Blocked {
			t.Errorf("proto %d, ICMP: got %+v, %v, want blocked", proto, res, err)
		}
		if proto != 0 {
			continue
		}
		res, err := fwsim.Simulate(rs, testEnv(), packetTo(tcp, "198.51.100.9", 443))
		if i := slices.IndexFunc(res.Steps, func(s fwsim.Step) bool { return s.Rule == "filter/0" }); err != nil || res.Verdict != fwsim.Rejected || i < 0 || !res.Steps[i].Reset {
			t.Errorf("TCP: got %+v, %v, want rejected with a reset", res, err)
		}
	}
}

// Two rules that ask the same question of one table, or of the routing table, get the same answer in one simulation.
func TestAnEnvAnswersEachQuestionOnce(t *testing.T) {
	var tables, routes int
	e := Env{Loaded: &Loaded{},
		Table: func(string, netip.Addr) (netip.Prefix, bool, error) {
			tables++
			return netip.MustParsePrefix("10.0.0.0/8"), tables == 1, nil
		},
		Lookup: func(netip.Addr) fwsim.Route {
			routes++
			return fwsim.Route{ID: "route/none", Kind: fwsim.RouteNone, Out: string(rune('a' + routes))}
		}}.once()
	a := netip.MustParseAddr("10.0.0.7")
	if x, y := e.Holds("<bl>", a, ""), e.Holds("<bl>", a, ""); x != y || x.Is != fwsim.Yes {
		t.Errorf("table: %+v then %+v, want Yes twice", x, y)
	}
	if x, y := e.Lookup(a), e.Lookup(a); x != y {
		t.Errorf("route: %+v then %+v, want the same", x, y)
	}
	if e.Holds("<bl>", netip.MustParseAddr("10.0.0.8"), ""); tables != 2 {
		t.Errorf("asked the table %d times, want another address asked", tables)
	}
}

// reloadAfter is pf that loads its rules again after the evaluation of the first read.
type reloadAfter struct {
	*fakePF
	checks int
}

func (r *reloadAfter) Current(*pfnl.Ruleset) (bool, error) { r.checks++; return r.checks != 5, nil }

// A reload during the evaluation leaves an answer of old rules and new tables: the reader starts over.
func TestAnAnswerStartsOverWhenPfReloadsDuringIt(t *testing.T) {
	src := &reloadAfter{fakePF: &fakePF{rules: map[string][]pfnl.Rule{"|0": {{Nr: 0, Action: drop, Dir: in, Quick: true}}}}}
	envs := 0
	res, err := answer(src, packetTo(tcp, "198.51.100.9", 443), func(l *Loaded) (Env, error) { envs++; return testEnv(), nil })
	if err != nil || res.Verdict != fwsim.Blocked || envs != 2 || src.reads != 2 {
		t.Errorf("got %+v, %v after %d reads and %d envs, want blocked after 2 of each", res, err, src.reads, envs)
	}
}

// pfSense's setting that disables all packet filtering runs pfctl -d, which keeps the rules loaded: none applies.
func TestAStoppedPfAppliesNoRule(t *testing.T) {
	src := &fakePF{rules: map[string][]pfnl.Rule{"|0": {{Nr: 0, Action: drop, Dir: in, Quick: true}}}}
	res, err := answer(src, packetTo(tcp, "198.51.100.9", 443), func(l *Loaded) (Env, error) { l.Stopped = true; return testEnv(), nil })
	if err != nil || res.Verdict != fwsim.Passed || slices.ContainsFunc(res.Steps, func(s fwsim.Step) bool { return s.Rule == "filter/0" }) {
		t.Errorf("got %+v, %v, want passed by no rule", res, err)
	}
}

// What the Env cannot read is pf's or the interfaces' to answer.
func TestAnAnswerWithoutAnEnvIsUnavailable(t *testing.T) {
	_, err := answer(&fakePF{}, packetTo(tcp, "198.51.100.9", 443), func(*Loaded) (Env, error) { return Env{}, errors.New("no ifconfig") })
	if !errors.Is(err, ErrUnavailable) {
		t.Errorf("got %v, want ErrUnavailable", err)
	}
}

// A failed ticket check after a failed anchor read keeps both errors.
func TestAFailedCheckKeepsTheAnchorsError(t *testing.T) {
	anchor, ticket := errors.New("anchor"), errors.New("ticket")
	err := stale(failing{current: ticket}, []*pfnl.Ruleset{{}}, anchor)
	if !errors.Is(err, anchor) || !errors.Is(err, ticket) {
		t.Errorf("got %v, want both errors", err)
	}
}

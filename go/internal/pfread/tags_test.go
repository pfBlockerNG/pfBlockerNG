package pfread

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/pfnl"
)

func steps(res fwsim.Result, rule string) (n int) {
	for _, s := range res.Steps {
		n += len(slices.DeleteFunc(append([]string{s.Rule}, s.Also...), func(id string) bool { return id != rule }))
	}
	return n
}

// pf tests a rule's tag once: a block return that is not quick and sets the tag it tests drops a ping, and counts once.
func TestABlockReturnThatRetagsDropsAPingOnce(t *testing.T) {
	l := &Loaded{Rules: map[uint8][]pfnl.Rule{pfnl.Filter: {
		{Nr: 0, Action: match, Dir: in, Tag: "seen"},
		{Nr: 1, Action: drop, Dir: in, Flags: returnBoth, Tagged: "seen", Tag: "classified"},
	}}}
	res, err := fwsim.Simulate(Convert(l), testEnv(), packetTo(1, "198.51.100.9", 0))
	if err != nil || res.Verdict != fwsim.Blocked || steps(res, "filter/1") != 1 {
		t.Errorf("got %+v, %v, want blocked by filter/1, named once", res, err)
	}
}

// pf_return answers ICMPv6 with nothing too.
func TestBlockReturnDropsICMPv6(t *testing.T) {
	l := &Loaded{Rules: map[uint8][]pfnl.Rule{pfnl.Filter: {{Action: drop, Dir: in, Flags: returnBoth}}}}
	p := fwsim.Packet{In: "igb1", Proto: 58, ICMPType: 128, Src: fwsim.Endpoint{Addr: netip.MustParseAddr("2001:db8::5")},
		Dst: fwsim.Endpoint{Addr: netip.MustParseAddr("2001:db8:1::9")}}
	if res, err := fwsim.Simulate(Convert(l), testEnv(), p); err != nil || res.Verdict != fwsim.Blocked {
		t.Errorf("got %+v, %v, want blocked", res, err)
	}
}

// pfSense's TFTP helper redirects to tftp-proxy on 127.0.0.1:6969 without a tag (filter.inc), which opens another connection.
func TestTheTFTPHelpersRedirectIsAProxys(t *testing.T) {
	l := &Loaded{Rules: map[uint8][]pfnl.Rule{pfnl.RDR: {{Action: pfnl.RDR, Family: inet, Proto: udp, NatPass: true,
		Dst: pfnl.Endpoint{PortOp: 2, Ports: pfnl.PortPair{First: 69}}, RDR: pfnl.Pool{Targets: []pfnl.Target{{Addr: net("127.0.0.1/32")}}, Ports: pfnl.PortPair{First: 6969}}}}}}
	if got := Convert(l).Ingress[0].Rules; len(got) != 1 || got[0].Unknown != "proxy" {
		t.Errorf("got %+v, want unknown proxy", got)
	}
}

// A tag that a loaded rule set replaces the one an ether rule may have set: a rule asking for the ether rule's tag no longer matches.
func TestATagThatARuleSetReplacesAnEtherRulesTag(t *testing.T) {
	l := &Loaded{Rules: map[uint8][]pfnl.Rule{pfnl.Filter: {
		{Nr: 0, Action: match, Dir: in, Tag: "classified"},
		{Nr: 1, Action: drop, Dir: in, Quick: true, Tagged: "external"},
		{Nr: 2, Action: pass, Dir: in, Quick: true},
	}}}
	res, err := fwsim.Simulate(Convert(l), testEnv(), packetTo(tcp, "198.51.100.9", 443))
	if err != nil || res.Verdict != fwsim.Passed {
		t.Errorf("got %+v, %v, want passed by filter/2", res, err)
	}
}

// IPv6's link-local and interface-local multicast have a scope too.
func TestScopedMulticastIsRoutable(t *testing.T) {
	e := testEnv()
	e.Lookup = func(netip.Addr) []fwsim.Route { return noRoute }
	for _, a := range []string{"ff02::1", "ff01::1"} {
		if got := e.Holds("no-route", netip.MustParseAddr(a), "igb1"); got.Is != fwsim.No {
			t.Errorf("%s: got %+v, want No", a, got)
		}
	}
}

// TCP takes the same NAT rule for all protocols, without the assumption.
func TestEndpointIndependentNATTranslatesTCPWithoutTheAssumption(t *testing.T) {
	l := &Loaded{Rules: map[uint8][]pfnl.Rule{pfnl.NAT: {{Action: pfnl.NAT, Family: inet,
		RDR: pfnl.Pool{Targets: []pfnl.Target{{Addr: net("203.0.113.1/32")}}, Opts: 0x40}}}}}
	res, err := fwsim.Simulate(Convert(l), testEnv(), packetTo(tcp, "198.51.100.9", 443))
	i := slices.IndexFunc(res.Steps, func(s fwsim.Step) bool { return s.Rule == "nat/0" })
	if err != nil || i < 0 || len(res.Steps[i].Assumes) != 0 || res.After.Src.Addr != netip.MustParseAddr("203.0.113.1") {
		t.Errorf("got %+v, %v, want nat/0 to 203.0.113.1 without assumptions", res, err)
	}
}

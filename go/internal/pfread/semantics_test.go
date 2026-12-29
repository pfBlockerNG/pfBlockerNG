package pfread

import (
	"net/netip"
	"reflect"
	"slices"
	"syscall"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/pfnl"
)

// pf_match_translation_rule tags the packet with the tag of the translation rule that matched: pfSense's NAT reflection passes what
// its rdr tagged PFREFLECT.
func TestATranslationTagsThePacket(t *testing.T) {
	to := []pfnl.Target{{Addr: net("192.168.1.10/32")}} // to 127.0.0.1 it is a proxy's, of unknown effect
	l := &Loaded{Rules: map[uint8][]pfnl.Rule{
		pfnl.RDR: {{Nr: 0, Action: pfnl.RDR, Family: inet, Proto: tcp, Tag: "PFREFLECT",
			Dst: pfnl.Endpoint{Addr: net("203.0.113.1/32"), PortOp: 2, Ports: pfnl.PortPair{First: 443}}, RDR: pfnl.Pool{Targets: to, Ports: pfnl.PortPair{First: 19000}}}},
		pfnl.Filter: {{Nr: 0, Action: drop, Dir: in}, {Nr: 1, Action: pass, Dir: in, Tagged: "PFREFLECT"}},
	}}
	rs := Convert(l)
	if got := rs.Ingress[0].Rules; len(got) != 1 || got[0].SetTag != "PFREFLECT" {
		t.Fatalf("rdr: %+v, want the tag PFREFLECT", got)
	}
	res, err := fwsim.Simulate(rs, testEnv(), fwsim.Packet{In: "igb1", Proto: tcp, Src: fwsim.Endpoint{Addr: netip.MustParseAddr("192.168.1.5")},
		Dst: fwsim.Endpoint{Addr: netip.MustParseAddr("203.0.113.1"), Port: pr(443, 443)}})
	i := slices.IndexFunc(res.Steps, func(s fwsim.Step) bool { return s.Point == fwsim.Ingress && s.Kind == fwsim.StepFilter })
	if err != nil || i < 0 || res.Steps[i].Rule != "filter/1" {
		t.Errorf("got %+v, %v, want the tagged pass to decide", res, err)
	}
}

// pf_match_translation_rule swaps the sides for PF_BINAT inbound alone: a no binat matches as it is written.
func TestNoBinatMatchesAsItIsWritten(t *testing.T) {
	l := &Loaded{Rules: map[uint8][]pfnl.Rule{pfnl.Binat: {{Nr: 0, Action: actNoBinat, Family: inet,
		Src: pfnl.Endpoint{Addr: net("198.51.100.7/32")}, Dst: pfnl.Endpoint{Addr: net("203.0.113.9/32")}}}}}
	got := Convert(l).Ingress[1].Rules
	want := fwsim.Match{Family: 4, Src: addrs(false, span("198.51.100.7/32")), Dst: addrs(false, span("203.0.113.9/32"))}
	if len(got) != 1 || !reflect.DeepEqual(got[0].Match, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

// pfi_instance_add leaves IPv6 link-local addresses out of :network and :0.
func TestLinkLocalAddressesAreLeftOutOfNetworksAndTheFirst(t *testing.T) {
	addrs := map[string][]netip.Prefix{"igb3": pfx("fe80::1/64", "2001:db8::1/64")}
	e := Env{Loaded: &Loaded{Addrs: addrs}}
	for _, c := range []struct {
		set, addr string
		want      fwsim.Truth
	}{
		{"(igb3:network)", "fe80::5", fwsim.No},
		{"(igb3:network)", "2001:db8::5", fwsim.Yes},
		{"(igb3:0)", "2001:db8::1", fwsim.Yes},
		{"(igb3:0)", "fe80::1", fwsim.No},
		{"(igb3)", "fe80::1", fwsim.Yes},
	} {
		if got := e.Holds(c.set, netip.MustParseAddr(c.addr), ""); got.Is != c.want {
			t.Errorf("%s holds %s: got %+v, want %v", c.set, c.addr, got, c.want)
		}
	}
	l := &Loaded{Addrs: addrs, Rules: map[uint8][]pfnl.Rule{pfnl.NAT: {{Action: pfnl.NAT, Family: inet6,
		RDR: pfnl.Pool{Targets: []pfnl.Target{{Addr: pfnl.Addr{Type: 2, Name: "igb3", IfaceFlags: 8}}}}}}}}
	if got := Convert(l).Egress[1].Rules; len(got) != 1 || got[0].Translate == nil || !reflect.DeepEqual(got[0].Translate.To, pfx("2001:db8::1/128")) {
		t.Errorf("nat to (igb3:0): %+v, want 2001:db8::1", got)
	}
}

func TestMoreThatTheModelCannotSay(t *testing.T) {
	for name, c := range map[string]struct {
		kind    uint8
		rule    pfnl.Rule
		unknown string
	}{
		// the firewall answers the SYN itself (pf_synproxy)
		"synproxy": {pfnl.Filter, pfnl.Rule{Action: pass, Dir: in, Proto: tcp, TCPFlags: 2, TCPFlagOf: 18, State: 3}, "synproxy"},
		"a nat port range from 0": {pfnl.NAT, pfnl.Rule{Action: pfnl.NAT, Family: inet,
			RDR: pfnl.Pool{Targets: []pfnl.Target{{Addr: net("203.0.113.5/32")}}, Ports: pfnl.PortPair{First: 0, Last: 2000}}}, "port"},
	} {
		rs := Convert(&Loaded{Rules: map[uint8][]pfnl.Rule{c.kind: {c.rule}}})
		var got []fwsim.Rule
		for _, l := range append(rs.Ingress, rs.Egress...) {
			got = append(got, l.Rules...)
		}
		if len(got) == 0 || got[0].Unknown != c.unknown {
			t.Errorf("%s: %+v, want unknown %q", name, got, c.unknown)
		}
	}
}

// PF_MATCHA masks the rule's address too: its host bits do not count.
func TestAnAddressIsMatchedByItsNetwork(t *testing.T) {
	a := net("192.0.2.0/24")
	a.Addr = ip("192.0.2.5")
	got := Convert(&Loaded{Rules: map[uint8][]pfnl.Rule{pfnl.Filter: {{Action: pass, Dir: in, Family: inet, Src: pfnl.Endpoint{Addr: a}}}}}).Ingress[2].Rules
	if want := addrs(false, span("192.0.2.0/24")); len(got) != 1 || !reflect.DeepEqual(got[0].Match.Src, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestALimitIsAssumedBeforeOnce(t *testing.T) {
	got := Convert(&Loaded{Rules: map[uint8][]pfnl.Rule{pfnl.Filter: {{Action: pass, Dir: in, Flags: once, Others: []uint16{15}}}}}).Ingress[2].Rules
	if len(got) != 1 || got[0].Assumes != "pf_limit" {
		t.Errorf("got %+v, want pf_limit assumed", got)
	}
}

func TestTheFirewallsAddressRoutesTheSameEachTime(t *testing.T) {
	e := Env{Loaded: &Loaded{Addrs: map[string][]netip.Prefix{"lo0": pfx("10.0.0.1/32"), "igb0": pfx("10.0.0.1/24"), "igb1": pfx("10.0.0.1/24")}}}
	for range 50 {
		if got := e.Route(fwsim.Packet{Dst: fwsim.Endpoint{Addr: netip.MustParseAddr("10.0.0.1")}}); len(got) != 1 || got[0].Out != "igb0" {
			t.Fatalf("got %+v, want igb0, the first by name", got)
		}
	}
}

// vanishing gives EINVAL for an anchor while pf loads its rules again, as when a reload removes the anchor.
type vanishing struct {
	*fakePF
	loads int
}

func (v *vanishing) Rules(anchor string, kind uint8) (*pfnl.Ruleset, error) {
	if anchor == "" && kind == pfnl.Filter {
		v.loads++
	}
	if anchor != "" && v.loads == 1 {
		return nil, syscall.EINVAL
	}
	return v.fakePF.Rules(anchor, kind)
}

func (v *vanishing) Current(*pfnl.Ruleset) (bool, error) { return v.loads > 1, nil }

func TestAnAnchorThatGoesWithAReloadStartsOver(t *testing.T) {
	v := &vanishing{fakePF: &fakePF{rules: map[string][]pfnl.Rule{"|0": {{AnchorCall: "miniupnpd"}}}}}
	if l, err := Load(v); err != nil || v.loads != 2 || len(l.Anchors[Anchor{0, "miniupnpd"}]) != 0 {
		t.Errorf("got %+v, %v after %d loads, want the second load", l, err, v.loads)
	}
}

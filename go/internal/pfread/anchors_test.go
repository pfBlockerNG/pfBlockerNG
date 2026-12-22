package pfread

import (
	"net/netip"
	"slices"
	"syscall"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/pfnl"
)

// anchored is a ruleset in an anchor, with its rules numbered as pf does.
func anchored(anchor string, rules ...pfnl.Rule) *pfnl.Ruleset {
	for i := range rules {
		rules[i].Nr = uint32(i)
	}
	return &pfnl.Ruleset{Anchor: anchor, Rules: rules}
}

// port is the condition of a destination port.
func port(p uint16) pfnl.Endpoint { return pfnl.Endpoint{PortOp: 2, Ports: [2]uint16{p}} }

// pf runs the filter rules of an anchor where the rule that steps into it is: a quick one ends the evaluation, the others go on, and
// so the last that matches decides, in the anchor or after it.
func TestFilterRulesOfAnAnchorAreInItsPlace(t *testing.T) {
	l := &Loaded{
		Rules: map[uint8][]pfnl.Rule{pfnl.Filter: {
			{Nr: 0, Action: drop},
			{Nr: 1, Action: pass, AnchorCall: "openvpn/*"},
			{Nr: 2, Action: pass, Proto: tcp, Dst: port(4)},
		}},
		Anchors: map[Anchor][]*pfnl.Ruleset{{pfnl.Filter, "openvpn/*"}: {
			anchored("openvpn/a", pfnl.Rule{Action: pass, Proto: tcp, Dst: port(1)}, pfnl.Rule{Action: drop, Proto: tcp, Quick: true, Dst: port(4)}),
			anchored("openvpn/b", pfnl.Rule{Action: drop, Proto: tcp, Dst: port(1)}, pfnl.Rule{Action: pass, Proto: tcp, Dst: port(2)}),
		}},
	}
	for p, want := range map[uint16]struct {
		rule    string
		verdict fwsim.Verdict
	}{
		1: {"filter/openvpn/b/0", fwsim.Blocked}, // the later anchor decides
		2: {"filter/openvpn/b/1", fwsim.Passed},
		3: {"filter/0", fwsim.Blocked},
		4: {"filter/openvpn/a/1", fwsim.Blocked}, // quick
	} {
		res, err := fwsim.Simulate(Convert(l), testEnv(), packetTo(tcp, "198.51.100.9", p))
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(res.Steps, func(s fwsim.Step) bool { return s.Kind == fwsim.StepFilter })
		if res.Steps[i].Rule != want.rule || res.Verdict != want.verdict {
			t.Errorf("port %d: got %s, %v, want %+v", p, res.Steps[i].Rule, res.Verdict, want)
		}
	}
}

// In an anchor for translations the first rule that matches decides. Of several anchors that one rule steps into, pf goes on to the next
// after a match (pf_step_into_translation_anchor), so the last that matches decides.
func TestOfTranslationAnchorsTheLastDecides(t *testing.T) {
	to := func(a string, p uint16) pfnl.Rule {
		return pfnl.Rule{Action: pfnl.RDR, Family: inet, Proto: tcp, Dst: port(p), RDR: pfnl.Pool{Targets: []pfnl.Target{{Addr: net(a)}}}}
	}
	main := to("10.0.0.9/32", 1)
	main.Nr = 1
	l := &Loaded{
		Rules: map[uint8][]pfnl.Rule{pfnl.RDR: {{Nr: 0, Action: pfnl.RDR, AnchorCall: "natrules/*"}, main}},
		Anchors: map[Anchor][]*pfnl.Ruleset{{pfnl.RDR, "natrules/*"}: {
			anchored("natrules/a", to("10.0.0.1/32", 1), to("10.0.0.2/32", 2)),
			anchored("natrules/b", to("10.0.0.3/32", 1), to("10.0.0.4/32", 1)),
		}},
	}
	for p, want := range map[uint16][2]string{1: {"rdr/natrules/b/0", "10.0.0.3"}, 2: {"rdr/natrules/a/1", "10.0.0.2"}} {
		res, err := fwsim.Simulate(Convert(l), testEnv(), packetTo(tcp, "198.51.100.9", p))
		if err != nil {
			t.Fatal(err)
		}
		if res.Steps[0].Rule != want[0] || res.After.Dst.Addr != netip.MustParseAddr(want[1]) {
			t.Errorf("port %d: got %s to %s, want %v", p, res.Steps[0].Rule, res.After.Dst.Addr, want)
		}
	}
}

// A condition of the rule that steps into an anchor, and what ends only the anchor, have no place in one list.
func TestAnchorsThatOneListCannotSayAreUnknown(t *testing.T) {
	table := pfnl.Rule{Action: pass, Src: pfnl.Endpoint{Addr: pfnl.Addr{Type: 3, Name: "vpn"}}}
	nat := pfnl.Rule{Action: pfnl.NAT, Family: inet, RDR: pfnl.Pool{Targets: []pfnl.Target{{Addr: net("192.0.2.1/32")}}}}
	tags := nat
	tags.Tag = "a"
	for name, c := range map[string]struct {
		kind         uint8
		call         pfnl.Rule
		sets         []*pfnl.Ruleset
		rule, reason string // "" for a rule that is known
	}{
		"quick":                       {pfnl.Filter, pfnl.Rule{Quick: true}, []*pfnl.Ruleset{anchored("x/a", pfnl.Rule{})}, "filter/0", "anchor"},
		"on an interface":             {pfnl.Filter, pfnl.Rule{Iface: "igb0"}, []*pfnl.Ruleset{anchored("x/a", pfnl.Rule{})}, "filter/0", "anchor"},
		"that tags":                   {pfnl.Filter, pfnl.Rule{Tag: "a"}, []*pfnl.Ruleset{anchored("x/a", pfnl.Rule{})}, "filter/0", "anchor"},
		"with a field":                {pfnl.Filter, pfnl.Rule{Others: []uint16{15}}, []*pfnl.Ruleset{anchored("x/a", pfnl.Rule{})}, "filter/0", "anchor"},
		"an anchor in it":             {pfnl.Filter, pfnl.Rule{}, []*pfnl.Ruleset{anchored("x/a", pfnl.Rule{AnchorCall: "y"})}, "filter/x/a/0", "anchor"},
		"a table, maybe of its own":   {pfnl.Filter, pfnl.Rule{}, []*pfnl.Ruleset{anchored("x/a", table)}, "filter/x/a/0", "anchor_table"},
		"a rule that ends the anchor": {pfnl.NAT, pfnl.Rule{Action: pfnl.NAT}, []*pfnl.Ruleset{anchored("x/a", pfnl.Rule{Action: 5}, nat)}, "nat/0", "anchor"},
		"tags of several":             {pfnl.NAT, pfnl.Rule{Action: pfnl.NAT}, []*pfnl.Ruleset{anchored("x/a", tags), anchored("x/b", nat)}, "nat/0", "anchor"},
		"tags of one":                 {pfnl.NAT, pfnl.Rule{Action: pfnl.NAT}, []*pfnl.Ruleset{anchored("x/a", tags)}, "nat/x/a/0", ""},
	} {
		c.call.AnchorCall = "x/*"
		rs := Convert(&Loaded{Rules: map[uint8][]pfnl.Rule{c.kind: {c.call}}, Anchors: map[Anchor][]*pfnl.Ruleset{{c.kind, "x/*"}: c.sets}})
		got := slices.Concat(rs.Egress[1].Rules, rs.Egress[2].Rules)
		if len(got) == 0 || got[0].ID != c.rule || got[0].Unknown != c.reason {
			t.Errorf("%s: got %+v, want %s, %q", name, got, c.rule, c.reason)
		}
	}
}

// A tag that only a rule in an anchor sets is known.
func TestAnAnchorsTagIsKnown(t *testing.T) {
	l := &Loaded{
		Rules:   map[uint8][]pfnl.Rule{pfnl.Filter: {{Nr: 0, AnchorCall: "x"}, {Nr: 1, Action: drop, Tagged: "a"}}},
		Anchors: map[Anchor][]*pfnl.Ruleset{{pfnl.Filter, "x"}: {anchored("x", pfnl.Rule{Action: match, Tag: "a"})}},
	}
	res, err := fwsim.Simulate(Convert(l), testEnv(), packetTo(tcp, "198.51.100.9", 443))
	if err != nil || res.Verdict != fwsim.Blocked {
		t.Errorf("got %+v, %v, want blocked by the tag", res, err)
	}
}

// changing is pf of which one anchor changes on its own, as when a VPN client leaves: until then its ruleset is not found or not current.
type changing struct {
	*fakePF
	gone, old bool
	left      int
}

func (c *changing) Rules(anchor string, kind uint8) (*pfnl.Ruleset, error) {
	if anchor != "" && c.gone && c.left > 0 {
		c.left--
		return nil, syscall.EINVAL
	}
	return c.fakePF.Rules(anchor, kind)
}

func (c *changing) Current(rs *pfnl.Ruleset) (bool, error) {
	if rs.Anchor != "" && !c.gone && c.left > 0 {
		c.left--
		if c.old {
			return false, nil
		}
		return false, syscall.EINVAL
	}
	return true, nil
}

func TestAnAnchorThatChangesOnItsOwnStartsOver(t *testing.T) {
	for name, c := range map[string]*changing{
		"gone before its rules are read": {gone: true, left: 1},
		"gone after":                     {left: 1},
		"loaded again":                   {old: true, left: 1},
	} {
		c.fakePF = &fakePF{rules: map[string][]pfnl.Rule{"|0": {{AnchorCall: "openvpn/*"}}, "openvpn/a|0": {{}}}, anchors: map[string][]string{"openvpn": {"a"}}}
		if l, err := Load(c); err != nil || len(l.Anchors[Anchor{0, "openvpn/*"}]) != 1 || c.reads != 2 {
			t.Errorf("%s: got %+v, %v after %d reads, want the rules after 2", name, l, err, c.reads)
		}
	}
}

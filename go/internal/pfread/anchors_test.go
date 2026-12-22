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

// Which translation decides when one in an anchor matches, and one outside that anchor too, depends on pf's version: the first, before
// FreeBSD fe96610ba943; then the last, also after the anchors; and since b5219c068fbc the last of the anchors. So it is unknown.
func TestATranslationInAnAnchorDecidesWhenNoOtherMatches(t *testing.T) {
	to := func(a string, p uint16) pfnl.Rule {
		return pfnl.Rule{Action: pfnl.RDR, Family: inet, Proto: tcp, Dst: port(p), RDR: pfnl.Pool{Targets: []pfnl.Target{{Addr: net(a)}}}}
	}
	no := func(p uint16) pfnl.Rule { return pfnl.Rule{Action: actNoRDR, Family: inet, Proto: tcp, Dst: port(p)} }
	first, main := to("10.0.0.8/32", 6), to("10.0.0.9/32", 1)
	first.Nr, main.Nr = 0, 2
	tags, tagged := to("10.0.0.5/32", 7), to("10.0.0.6/32", 7)
	tags.Tag, tagged.Tagged = "a", "a"
	l := &Loaded{
		Rules: map[uint8][]pfnl.Rule{pfnl.RDR: {first, {Nr: 1, Action: pfnl.RDR, AnchorCall: "natrules/*"}, main}},
		Anchors: map[Anchor][]*pfnl.Ruleset{{pfnl.RDR, "natrules/*"}: {
			anchored("natrules/a", to("10.0.0.1/32", 1), to("10.0.0.2/32", 2), to("10.0.0.3/32", 2), to("10.0.0.3/32", 3), no(4), no(5), to("10.0.0.3/32", 6), tags),
			anchored("natrules/b", to("10.0.0.4/32", 3), to("10.0.0.4/32", 5), tagged),
		}},
	}
	for p, want := range map[uint16]struct{ rule, dst, why string }{
		1: {"rdr/natrules/a/0", "192.0.2.1", fwsim.WhyOrder}, // the main ruleset has one after it
		2: {"rdr/natrules/a/1", "10.0.0.2", ""},              // the first of its anchor
		3: {"rdr/natrules/a/3", "192.0.2.1", fwsim.WhyOrder}, // the next anchor has one
		4: {"rdr/natrules/a/4", "192.0.2.1", ""},             // no rdr
		5: {"rdr/natrules/a/5", "192.0.2.1", fwsim.WhyOrder}, // no rdr, and the next anchor has one
		6: {"rdr/0", "10.0.0.8", ""},                         // before the anchors
		7: {"rdr/natrules/a/7", "192.0.2.1", fwsim.WhyOrder}, // the next anchor has one for its tag
	} {
		res, err := fwsim.Simulate(Convert(l), testEnv(), packetTo(tcp, "192.0.2.1", p))
		if err != nil {
			t.Fatal(err)
		}
		s := res.Steps[0]
		if s.Rule != want.rule || s.Why != want.why || s.After.Dst.Addr != netip.MustParseAddr(want.dst) {
			t.Errorf("port %d: got %+v, want %+v", p, s, want)
		}
	}
}

// A condition of the rule that steps into an anchor has no place in the anchor's rules, nor what is in the anchor besides rules.
func TestAnchorsThatOneListCannotSayAreUnknown(t *testing.T) {
	table := pfnl.Rule{Action: pass, Src: pfnl.Endpoint{Addr: pfnl.Addr{Type: 3, Name: "vpn"}}}
	for name, c := range map[string]struct {
		kind         uint8
		call         pfnl.Rule
		sets         []*pfnl.Ruleset
		rule, reason string
	}{
		"quick":                     {pfnl.Filter, pfnl.Rule{Quick: true}, []*pfnl.Ruleset{anchored("x/a", pfnl.Rule{})}, "filter/0", "anchor"},
		"on an interface":           {pfnl.Filter, pfnl.Rule{Iface: "igb0"}, []*pfnl.Ruleset{anchored("x/a", pfnl.Rule{})}, "filter/0", "anchor"},
		"that tags":                 {pfnl.Filter, pfnl.Rule{Tag: "a"}, []*pfnl.Ruleset{anchored("x/a", pfnl.Rule{})}, "filter/0", "anchor"},
		"with a field":              {pfnl.Filter, pfnl.Rule{Others: []uint16{15}}, []*pfnl.Ruleset{anchored("x/a", pfnl.Rule{})}, "filter/0", "anchor"},
		"an anchor in it":           {pfnl.Filter, pfnl.Rule{}, []*pfnl.Ruleset{anchored("x/a", pfnl.Rule{AnchorCall: "y"})}, "filter/x/a/0", "anchor"},
		"a table, maybe of its own": {pfnl.Filter, pfnl.Rule{}, []*pfnl.Ruleset{anchored("x/a", table)}, "filter/x/a/0", "anchor_table"},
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

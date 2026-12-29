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
func port(p uint16) pfnl.Endpoint { return pfnl.Endpoint{PortOp: 2, Ports: pfnl.PortPair{First: p}} }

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
// FreeBSD fe96610ba943; then the last, also after the anchors; and since b5219c068fbc the first rule that steps into anchors with a match,
// and of its anchors the last. So it is unknown.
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
	for name, c := range map[string]struct {
		call, in     pfnl.Rule
		rule, reason string
	}{
		"quick":           {pfnl.Rule{Quick: true}, pfnl.Rule{}, "filter/0", "anchor"},
		"on an interface": {pfnl.Rule{Iface: "igb0"}, pfnl.Rule{}, "filter/0", "anchor"},
		"that tags":       {pfnl.Rule{Tag: "a"}, pfnl.Rule{}, "filter/0", "anchor"},
		"with a field":    {pfnl.Rule{Others: []uint16{15}}, pfnl.Rule{}, "filter/0", "anchor"},
		"an anchor in it": {pfnl.Rule{}, pfnl.Rule{AnchorCall: "y"}, "filter/x/a/0", "anchor"},
	} {
		c.call.AnchorCall = "x/*"
		rs := Convert(&Loaded{Rules: map[uint8][]pfnl.Rule{pfnl.Filter: {c.call}}, Anchors: map[Anchor][]*pfnl.Ruleset{{pfnl.Filter, "x/*"}: {anchored("x/a", c.in)}}})
		got := rs.Egress[2].Rules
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
	gone, current error // what Rules, or else Current, gives for the anchor's ruleset until then
	changed       bool
}

func (c *changing) Rules(anchor string, kind uint8) (*pfnl.Ruleset, error) {
	if anchor != "" && c.gone != nil && !c.changed {
		c.changed = true
		return nil, c.gone
	}
	return c.fakePF.Rules(anchor, kind)
}

func (c *changing) Current(rs *pfnl.Ruleset) (bool, error) {
	if rs.Anchor != "" && !c.changed {
		c.changed = true
		return false, c.current
	}
	return true, nil
}

func TestAnAnchorThatChangesOnItsOwnStartsOver(t *testing.T) {
	for name, c := range map[string]*changing{
		"gone before its rules are read": {gone: syscall.EINVAL},
		"gone while they are read":       {gone: syscall.ENOENT},
		"gone after":                     {current: syscall.EINVAL},
		"loaded again":                   {},
	} {
		c.fakePF = &fakePF{rules: map[string][]pfnl.Rule{"|0": {{AnchorCall: "openvpn/*"}}, "openvpn/a|0": {{}}}, anchors: map[string][]string{"openvpn": {"a"}}}
		if l, err := Load(c); err != nil || len(l.Anchors[Anchor{0, "openvpn/*"}]) != 1 || c.reads != 2 {
			t.Errorf("%s: got %+v, %v after %d reads, want the rules after 2", name, l, err, c.reads)
		}
	}
}

// A table in an anchor's rule may be the anchor's own, which the main ruleset's table of that name says nothing of, whether it is there,
// holds the address, or not.
func TestATableInAnAnchorIsUnknown(t *testing.T) {
	for _, name := range []string{"missing", "holds", "other"} {
		for _, not := range []bool{false, true} {
			for _, side := range []string{"source", "destination"} {
				rule := pfnl.Rule{Action: drop, Quick: true, Proto: tcp}
				e := pfnl.Endpoint{Addr: pfnl.Addr{Type: 3, Name: name}, Not: not}
				if rule.Src = e; side == "destination" {
					rule.Src, rule.Dst = pfnl.Endpoint{}, e
				}
				l := &Loaded{
					Rules:   map[uint8][]pfnl.Rule{pfnl.Filter: {{Nr: 0, AnchorCall: "x"}, {Nr: 1, Action: pass, Quick: true}}},
					Anchors: map[Anchor][]*pfnl.Ruleset{{pfnl.Filter, "x"}: {anchored("x", rule)}},
				}
				env := testEnv()
				env.Table = func(table string, _ netip.Addr) (netip.Prefix, bool, error) {
					if table == "missing" {
						return netip.Prefix{}, false, syscall.ESRCH
					}
					return netip.Prefix{}, table == "holds", nil
				}
				res, err := fwsim.Simulate(Convert(l), env, packetTo(tcp, "198.51.100.9", 443))
				if err != nil {
					t.Fatal(err)
				}
				if s := res.Steps[len(res.Steps)-1]; res.Verdict != fwsim.VerdictUnknown || s.Rule != "filter/x/0" || s.Why != "anchor_table" {
					t.Errorf("%s, not %t, %s: got %v by %+v", name, not, side, res.Verdict, s)
				}
				rule.Action, rule.Quick = pfnl.RDR, false
				rule.RDR = pfnl.Pool{Targets: []pfnl.Target{{Addr: net("10.0.0.1/32")}}}
				rule.Family = inet
				rdr, err := fwsim.Simulate(Convert(&Loaded{
					Rules:   map[uint8][]pfnl.Rule{pfnl.RDR: {{Nr: 0, Action: pfnl.RDR, AnchorCall: "x"}}},
					Anchors: map[Anchor][]*pfnl.Ruleset{{pfnl.RDR, "x"}: {anchored("x", rule)}},
				}), env, packetTo(tcp, "198.51.100.9", 443))
				if err != nil || rdr.Steps[0].Rule != "rdr/x/0" || rdr.Steps[0].Why != "anchor_table" {
					t.Errorf("%s, not %t, %s, for a port forward: got %+v, %v", name, not, side, rdr, err)
				}
				udp, err := fwsim.Simulate(Convert(l), env, packetTo(17, "198.51.100.9", 443))
				if err != nil || udp.Verdict != fwsim.Passed {
					t.Errorf("%s: another protocol: got %+v, %v, want passed", name, udp, err)
				}
			}
		}
	}
}

// pf evaluates an anchor each time that a rule steps into it, and a tag of the first time may change what matches the second.
func TestATranslationAnchorSteppedIntoTwice(t *testing.T) {
	to := func(a string) pfnl.Rule {
		return pfnl.Rule{Action: pfnl.RDR, Family: inet, Proto: tcp, RDR: pfnl.Pool{Targets: []pfnl.Target{{Addr: net(a)}}}}
	}
	first := to("10.0.0.1/32")
	first.Tag, first.Tagged, first.TaggedNot = "a", "a", true
	l := &Loaded{
		Rules:   map[uint8][]pfnl.Rule{pfnl.RDR: {{Nr: 0, Action: pfnl.RDR, AnchorCall: "x"}, {Nr: 1, Action: pfnl.RDR, AnchorCall: "x"}}},
		Anchors: map[Anchor][]*pfnl.Ruleset{{pfnl.RDR, "x"}: {anchored("x", first, to("10.0.0.2/32"))}},
	}
	res, err := fwsim.Simulate(Convert(l), testEnv(), packetTo(tcp, "192.0.2.1", 1))
	if err != nil || res.Steps[0].Why != fwsim.WhyOrder {
		t.Errorf("got %+v, %v, want %q", res, err, fwsim.WhyOrder)
	}
}

// A rule that steps into an anchor may have an effect when the anchor holds no rules, too: pf tags at it, a translation's picks the
// routing table, and since FreeBSD fe96610ba943 a quick one ends the evaluation.
func TestAnEmptyAnchorWithAnEffectIsUnknown(t *testing.T) {
	for name, call := range map[string]pfnl.Rule{"a tag": {Tag: "a"}, "a routing table": {Others: []uint16{13}}, "quick": {Quick: true}} {
		for kind, id := range map[uint8]string{pfnl.Filter: "filter/0", pfnl.RDR: "rdr/0"} {
			call.Action, call.AnchorCall = kind, "x"
			res, err := fwsim.Simulate(Convert(&Loaded{Rules: map[uint8][]pfnl.Rule{kind: {call}}}), testEnv(), packetTo(tcp, "198.51.100.9", 443))
			if err != nil {
				t.Fatal(err)
			}
			if s := res.Steps[len(res.Steps)-1]; s.Rule != id || s.Why != "anchor" {
				t.Errorf("%s, %s: got %+v, want unknown", name, id, res)
			}
		}
	}
}

// listing is pf whose anchors change after they are listed for the first time.
type listing struct {
	*fakePF
	first  []string
	listed bool
}

func (l *listing) Anchors(path string) ([]string, error) {
	if !l.listed {
		l.listed = true
		return l.first, nil
	}
	return l.fakePF.Anchors(path)
}

func TestAnchorsThatChangeWhileTheyAreListedStartOver(t *testing.T) {
	for name, first := range map[string][]string{
		"one more, whose rules of the other kinds are read": {"a"},
		"one twice, for another that came or went":          {"b", "b"}, // pf gives them by their place in the order
	} {
		pf := &listing{first: first, fakePF: &fakePF{
			rules: map[string][]pfnl.Rule{
				"|0": {{AnchorCall: "tftp-proxy/*"}}, "tftp-proxy/a|0": {{}}, "tftp-proxy/b|0": {{}},
				"|8": {{Action: pfnl.RDR, AnchorCall: "tftp-proxy/*"}}, "tftp-proxy/a|8": {{}}, "tftp-proxy/b|8": {{}},
			},
			anchors: map[string][]string{"tftp-proxy": {"a", "b"}},
		}}
		l, err := Load(pf)
		if err != nil {
			t.Fatal(err)
		}
		for _, kind := range []uint8{pfnl.Filter, pfnl.RDR} {
			sets := l.Anchors[Anchor{kind, "tftp-proxy/*"}]
			if len(sets) != 2 || sets[0].Anchor != "tftp-proxy/a" || sets[1].Anchor != "tftp-proxy/b" {
				t.Errorf("%s: got %+v of kind %d, want a and b", name, sets, kind)
			}
		}
	}
}

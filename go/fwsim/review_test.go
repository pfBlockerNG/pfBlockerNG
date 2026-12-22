package fwsim

import (
	"net/netip"
	"strings"
	"testing"
)

// Rulesets that no platform can have are refused, so a mistake of a reader is not taken for an answer.
func TestRulesetsThatCannotBe(t *testing.T) {
	for name, rs := range map[string]*Ruleset{
		"a rewrite to port 0": {Ingress: []List{{Kind: Translation, Rules: []Rule{{ID: "t", Final: true,
			Translate: &Rewrite{To: pfx("10.0.0.5/32"), Port: Ports{0, 1}, PortFrom: 2000}}}}}},
		"an egress interface on the way in":    {Ingress: []List{{Default: Pass, Rules: []Rule{{ID: "r", Action: Pass, Match: Match{Out: on("wan")}}}}}},
		"an egress interface for the firewall": {Local: []List{{Default: Pass, Rules: []Rule{{ID: "r", Action: Pass, Match: Match{Out: on("wan")}}}}}},
		"a group in a filter list":             {Ingress: []List{{Default: Pass, Rules: []Rule{{ID: "r", Action: Pass, Final: true, Group: "g"}}}}},
		"a group of a rule that is not final":  {Ingress: []List{{Kind: Translation, Rules: []Rule{{ID: "r", Group: "g"}}}}},
		"a list of another kind":               {Ingress: []List{{Kind: 2}}},
		"a masquerade to a network": {Egress: []List{{Kind: Translation, Rules: []Rule{{ID: "t", Final: true,
			Translate: &Rewrite{Masquerade: true, To: pfx("203.0.113.0/24")}}}}}},
		"a masquerade that keeps the host": {Egress: []List{{Kind: Translation, Rules: []Rule{{ID: "t", Final: true,
			Translate: &Rewrite{Masquerade: true, KeepHost: true}}}}}},
		"a mapped address": {Egress: []List{{Kind: Translation, Rules: []Rule{{ID: "t", Final: true,
			Translate: &Rewrite{To: pfx("::ffff:192.0.2.1/128")}}}}}},
	} {
		_, env := filter()
		if got, err := Simulate(rs, env, pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:2000")); err == nil {
			t.Errorf("%s: no error, but:\n%s", name, show(got))
		}
	}
}

// What a translation leaves open is still sure when the conditions cover all of it together, or none of it.
func TestOpenEndsAndConditionsThatCoverThem(t *testing.T) {
	for _, c := range []struct {
		name string
		m    Match
		want string
		pool []netip.Prefix
	}{
		{"two ranges of ports that cover it", Match{SrcPort: []Ports{{1, 1999}, {2000, 65535}}}, "egress filter drop r", nil},
		{"ranges in any order", Match{SrcPort: []Ports{{30000, 65535}, {1, 1023}, {1024, 29999}}}, "egress filter drop r", nil},
		{"ranges with a hole", Match{SrcPort: []Ports{{1, 1999}, {2001, 65535}}}, "egress filter none r why=source_port", nil},
		{"a range of ports turned around", Match{SrcPort: []Ports{{5000, 4000}}}, "egress filter pass  default", nil},
		{"a range of addresses turned around", Match{Src: []Addrs{{Any: []Addr{{First: addr("1.0.0.2"), Last: addr("1.0.0.1")}}}}}, "egress filter pass  default", pfx("1.0.0.0/30")},
	} {
		rs, env := filter()
		if c.pool == nil {
			c.pool = pfx("1.0.0.1/32", "1.0.0.2/32")
		}
		rs.Egress = []List{
			{Kind: Translation, Rules: []Rule{{ID: "t", Final: true, Translate: &Rewrite{To: c.pool, Port: Ports{1024, 65535}}}}},
			{Default: Pass, Rules: []Rule{{ID: "r", Action: Drop, Match: c.m}}},
		}
		got, err := Simulate(rs, env, pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:443"))
		if err != nil {
			t.Fatal(err)
		}
		if lines := strings.Split(show(got), "\n"); len(lines) < 2 || lines[len(lines)-2] != c.want {
			t.Errorf("%s: got\n%s\nwant the last step\n%s", c.name, show(got), c.want)
		}
	}
}

// An answer of the platform that the model does not have is not taken for a route or an address.
func TestAnswersThatCannotBe(t *testing.T) {
	_, env := filter()
	for name, route := range map[string]Route{
		"a kind of route that is not": {ID: "odd", Kind: 9},
		"a mapped source":             {ID: "gw", Kind: RouteForward, Out: "wan", Source: addr("::ffff:192.0.2.1")},
		"a source with a zone":        {ID: "gw", Kind: RouteForward, Out: "wan", Source: netip.MustParseAddr("fe80::1%wan")},
	} {
		env.routes = map[string]Route{"::/0": route}
		rs := &Ruleset{Egress: []List{{Kind: Translation, Rules: []Rule{{ID: "t", Final: true, Translate: &Rewrite{Masquerade: true}}}}}}
		got, err := Simulate(rs, env, pkt("lan", "tcp", "fd00::20", "[2001:db8::1]:443"))
		if err != nil {
			t.Fatal(err)
		}
		if got.Verdict != VerdictUnknown {
			t.Errorf("%s: got\n%s", name, show(got))
		}
	}
}

// A result is the caller's to keep: it shares nothing with the ruleset that changes later.
func TestAResultSharesNothingWithTheRuleset(t *testing.T) {
	rs, env := filter()
	gateways := []Route{{ID: "a", Kind: RouteForward, Out: "wan"}, {ID: "b", Kind: RouteForward, Out: "wan2"}}
	pool := pfx("1.0.0.0/30")
	rs.Ingress = []List{{Default: Pass, Rules: []Rule{{ID: "in", Action: Pass, Gateways: gateways}}}}
	rs.Egress = []List{
		{Kind: Translation, Rules: []Rule{{ID: "t", Final: true, Translate: &Rewrite{To: pool}}}},
		{Default: Pass, Rules: []Rule{{ID: "out", Action: Pass, Gateways: gateways}}},
	}
	in, err := Simulate(rs, env, pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:443"))
	if err != nil {
		t.Fatal(err)
	}
	rs.Ingress = nil
	out, err := Simulate(rs, env, pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:443"))
	if err != nil {
		t.Fatal(err)
	}
	before := show(in) + show(out)
	gateways[0].Out, pool[0] = "changed", netip.MustParsePrefix("2.0.0.0/30")
	if after := show(in) + show(out); after != before {
		t.Errorf("before\n%s\nafter\n%s", before, after)
	}
}

// A match in a group ends the group; with another match after it, outside the group, nothing says which decides.
func TestAMatchInAGroupDecidesWhenNoOtherMatches(t *testing.T) {
	rule := func(id, group string, p uint16) Rule {
		return Rule{ID: id, Group: group, Final: true, Match: Match{DstPort: port(p)}, Translate: &Rewrite{To: pfx("1.0.0.1/32")}}
	}
	maybe := rule("maybe", "", 4)
	maybe.Match.SrcPort = port(5000) // the packet does not say its source port
	rs := &Ruleset{Ingress: []List{{Kind: Translation, Rules: []Rule{
		rule("a1", "a", 1), {ID: "without effect"}, rule("a2", "a", 1), rule("a3", "a", 2), rule("a4", "a", 3), rule("a5", "a", 4),
		rule("b1", "b", 2), rule("main", "", 3), maybe,
	}}}}
	for p, want := range map[string]struct{ rule, why string }{
		"1": {"a1", ""}, "2": {"a3", WhyOrder}, "3": {"a4", WhyOrder}, "4": {"a5", WhyOrder},
	} {
		got, err := Simulate(rs, fakeEnv{}, pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:"+p))
		if err != nil {
			t.Fatal(err)
		}
		s := got.Steps[0]
		if s.Rule != want.rule || s.Why != want.why || (s.After.Dst.Addr == addr("1.0.0.1")) != (s.Why == "") {
			t.Errorf("port %s: got %+v, want %+v", p, s, want)
		}
	}
}

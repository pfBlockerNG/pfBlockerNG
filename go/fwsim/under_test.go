package fwsim

import (
	"slices"
	"testing"
)

// The traffic of tun0 passes the rules of enc0 too: before its own on the way in, after them on the way out. Each step is written as its
// rule or its code.
func TestTheRulesOfAnInterfaceUnderATunnels(t *testing.T) {
	on := func(id, iface string, action Action, covers bool) Rule {
		return Rule{ID: id, Match: Match{In: []Names{{Any: []string{iface}}}}, Action: action, Covers: covers}
	}
	out := func(id, iface string, action Action, covers bool) Rule {
		return Rule{ID: id, Match: Match{Out: []Names{{Any: []string{iface}}}}, Action: action, Covers: covers}
	}
	to := func(id, iface, to string) Rule {
		return Rule{ID: id, Match: Match{In: []Names{{Any: []string{iface}}}}, Final: true, Translate: &Rewrite{To: pfx(to)}}
	}
	from := func(id, iface string, rw Rewrite) Rule {
		return Rule{ID: id, Match: Match{Out: []Names{{Any: []string{iface}}}}, Final: true, Translate: &rw}
	}
	gw := func(r Rule, hops ...Route) Rule {
		r.Gateways = hops
		return r
	}
	hop := func(iface string) Route { return Route{ID: "gw-" + iface, Kind: RouteForward, Out: iface} }
	block := func(rules ...Rule) List { return List{Rules: rules, Default: Drop, DefaultID: "policy"} }
	nat := func(rules ...Rule) List { return List{Kind: Translation, Rules: rules} }
	under := map[string]Under{"tun0": {In: "enc0", Out: "enc0"}}
	for _, c := range []struct {
		name            string
		in              string
		ingress, egress []List
		under           map[string]Under
		out             string
		want            []string
		verdict         Verdict
	}{
		{name: "in, a pass that covers", in: "tun0", ingress: []List{block(on("enc", "enc0", Pass, true))}, want: []string{"enc", "route"}, verdict: Passed},
		{name: "in, one that does not", in: "tun0", ingress: []List{block(on("enc", "enc0", Pass, false))}, want: []string{"enc", "policy"}, verdict: Blocked},
		{name: "in, both pass", in: "tun0", ingress: []List{block(on("enc", "enc0", Pass, false), on("tun", "tun0", Pass, false))},
			want: []string{"enc", "tun", "route"}, verdict: Passed},
		{name: "in, blocked under it", in: "tun0", ingress: []List{block(on("tun", "tun0", Pass, true))}, want: []string{"policy"}, verdict: Blocked},
		{name: "in, a block does not cover", in: "tun0", ingress: []List{block(on("enc", "enc0", Drop, true))}, want: []string{"enc"}, verdict: Blocked},
		{name: "in, translated under it", in: "tun0", ingress: []List{nat(to("rdr", "enc0", "10.0.0.9/32")), block(on("enc", "enc0", Pass, true))},
			want: []string{"rdr", "enc", "policy"}, verdict: Blocked},
		{name: "in, translated to what it has", in: "tun0", ingress: []List{nat(to("rdr", "enc0", "192.0.2.1/32")), block(on("enc", "enc0", Pass, true))},
			want: []string{"rdr", "enc", "route"}, verdict: Passed},
		{name: "in, perhaps translated", in: "tun0", ingress: []List{nat(to("rdr", "enc0", "192.0.2.0/24")), block(on("enc", "enc0", Pass, true))},
			want: []string{"rdr", "enc", WhyMayNotChange}, verdict: VerdictUnknown},
		{name: "in, sent to a gateway under it", in: "tun0", ingress: []List{block(gw(on("enc", "enc0", Pass, false), hop("wan0")))},
			want: []string{"enc", "enc"}, verdict: Passed},
		{name: "in, by another interface", in: "lan0", ingress: []List{block(on("enc", "enc0", Pass, true))}, want: []string{"policy"}, verdict: Blocked},
		{name: "in, not seen under it", in: "tun0", under: map[string]Under{"tun0": {}}, ingress: []List{block(on("enc", "enc0", Pass, true))},
			want: []string{"policy"}, verdict: Blocked},

		{name: "out, a pass that covers", in: "lan0", out: "tun0", egress: []List{block(out("tun", "tun0", Pass, true))}, want: []string{"route", "tun"}, verdict: Passed},
		{name: "out, one that does not", in: "lan0", out: "tun0", egress: []List{block(out("tun", "tun0", Pass, false))},
			want: []string{"route", "tun", "policy"}, verdict: Blocked},
		{name: "out, both pass", in: "lan0", out: "tun0", egress: []List{block(out("tun", "tun0", Pass, false), out("enc", "enc0", Pass, false))},
			want: []string{"route", "tun", "enc"}, verdict: Passed},
		{name: "out, blocked on its own", in: "lan0", out: "tun0", egress: []List{block(out("enc", "enc0", Pass, false))}, want: []string{"route", "policy"}, verdict: Blocked},
		{name: "out, translated twice", in: "lan0", out: "tun0", egress: []List{
			nat(from("nat", "tun0", Rewrite{To: pfx("10.0.0.1/32")}), from("nat2", "enc0", Rewrite{To: pfx("10.0.0.2/32")})),
			block(out("tun", "tun0", Pass, true), out("enc", "enc0", Pass, true))}, want: []string{"route", "nat", "tun", "nat2", "enc"}, verdict: Passed},
		{name: "out, an open address translated by its host", in: "lan0", out: "tun0", egress: []List{
			nat(from("nat", "tun0", Rewrite{To: pfx("10.0.0.0/24")}), from("binat", "enc0", Rewrite{To: pfx("10.1.0.0/24"), KeepHost: true})),
			block(out("tun", "tun0", Pass, true), out("enc", "enc0", Pass, true))}, want: []string{"route", "nat", "tun", WhyAddress}, verdict: VerdictUnknown},
		{name: "out, dropped between the two", in: "lan0", out: "tun0", under: map[string]Under{"tun0": {Out: "enc0", Why: "down"}},
			egress: []List{block(out("tun", "tun0", Pass, true))}, want: []string{"route", "tun", "down"}, verdict: VerdictUnknown},
		{name: "out, dropped though nothing is under it", in: "lan0", out: "tun0", under: map[string]Under{"tun0": {Why: "down"}}, want: []string{"route", "down"}, verdict: VerdictUnknown},
		{name: "out, by a gateway of the way in", in: "lan0", ingress: []List{block(gw(on("lan", "lan0", Pass, false), hop("tun0")))},
			egress: []List{block(out("tun", "tun0", Pass, false))}, want: []string{"lan", "lan", "tun", "policy"}, verdict: Blocked},
		{name: "out, by a gateway of the way out", in: "lan0", egress: []List{block(gw(out("wan", "wan0", Pass, false), hop("tun0")))},
			want: []string{"route", "wan", "policy"}, verdict: Blocked},
		{name: "out, by a gateway away from it", in: "lan0", out: "tun0", egress: []List{block(gw(out("tun", "tun0", Pass, false), hop("wan0")))},
			want: []string{"route", "tun"}, verdict: Passed},
		{name: "out, by one of two gateways", in: "lan0", egress: []List{block(gw(out("wan", "wan0", Pass, false), hop("wan0"), hop("tun0")))},
			want: []string{"route", WhyOneOf}, verdict: VerdictUnknown},
		{name: "the firewall's own", out: "tun0", egress: []List{block(out("tun", "tun0", Pass, false))}, want: []string{"route", "tun", "policy"}, verdict: Blocked},
	} {
		if c.under == nil {
			c.under = under
		}
		if c.out == "" {
			c.out = "wan0"
		}
		p := Packet{FromFirewall: c.in == "", In: c.in, Proto: 50, Src: Endpoint{Addr: addr("198.51.100.7")}, Dst: Endpoint{Addr: addr("192.0.2.1")}}
		env := fakeEnv{routes: map[string]Route{"0.0.0.0/0": {ID: "route", Kind: RouteForward, Out: c.out}}}
		res, err := Simulate(&Ruleset{Ingress: c.ingress, Egress: c.egress, Under: c.under}, env, p)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		var got []string
		for _, s := range res.Steps {
			if s.Why != "" {
				got = append(got, s.Why)
			} else if s.Rule != "" {
				got = append(got, s.Rule)
			}
		}
		if !slices.Equal(got, c.want) || res.Verdict != c.verdict {
			t.Errorf("%s: got %q, verdict %d; want %q, %d", c.name, got, res.Verdict, c.want, c.verdict)
		}
		if res.After.In != c.in {
			t.Errorf("%s: the packet comes in on %q in the end, not on %q", c.name, res.After.In, c.in)
		}
	}
}

// A step shows the interface that its rules are for, and a set is asked with it.
func TestTheInterfaceUnderATunnelIsTheOneThatItsRulesSee(t *testing.T) {
	asks := func(id, iface string) Rule {
		return Rule{ID: id, Match: Match{In: []Names{{Any: []string{iface}}}, Src: []Addrs{at("<way>")}}, Action: Pass}
	}
	env := fakeEnv{sets: map[string][]string{"way@enc0": {"198.51.100.0/24"}}, routes: map[string]Route{"0.0.0.0/0": {Kind: RouteForward, Out: "wan0"}}}
	res, err := Simulate(&Ruleset{Ingress: []List{{Rules: []Rule{asks("enc", "enc0"), asks("tun", "tun0")}, Default: Drop, DefaultID: "policy"}},
		Under: map[string]Under{"tun0": {In: "enc0"}}}, env, Packet{In: "tun0", Proto: 50, Src: Endpoint{Addr: addr("198.51.100.7")}, Dst: Endpoint{Addr: addr("192.0.2.1")}})
	if err != nil || len(res.Steps) != 2 {
		t.Fatalf("got %+v, %v", res, err)
	}
	for i, want := range []struct{ rule, in string }{{"enc", "enc0"}, {"policy", "tun0"}} {
		if s := res.Steps[i]; s.Rule != want.rule || s.After.In != want.in {
			t.Errorf("step %d: got %s in on %s, want %+v", i, s.Rule, s.After.In, want)
		}
	}
}

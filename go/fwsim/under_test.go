package fwsim

import (
	"slices"
	"testing"
)

// The rules see the traffic of tun0 on enc0: instead of on tun0 on the way in, and after it on the way out. Each step is written as its rule
// or its code.
func TestTheRulesOfAnInterfaceUnderATunnels(t *testing.T) {
	on := func(id, iface string, action Action, keeps Keeps) Rule {
		return Rule{ID: id, Match: Match{In: []Names{{Any: []string{iface}}}}, Action: action, Keeps: keeps}
	}
	out := func(id, iface string, action Action, keeps Keeps) Rule {
		return Rule{ID: id, Match: Match{Out: []Names{{Any: []string{iface}}}}, Action: action, Keeps: keeps}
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
		{name: "in, seen under it alone", in: "tun0", ingress: []List{block(on("enc", "enc0", Pass, KeepsHere))}, want: []string{"enc", "route"}, verdict: Passed},
		{name: "in, not seen on its own", in: "tun0", ingress: []List{block(on("tun", "tun0", Pass, KeepsEverywhere))}, want: []string{"policy"}, verdict: Blocked},
		{name: "in, sent to a gateway under it", in: "tun0", ingress: []List{block(gw(on("enc", "enc0", Pass, KeepsHere), hop("wan0")))},
			want: []string{"enc", "enc"}, verdict: Passed},
		{name: "in, by another interface", in: "lan0", ingress: []List{block(on("enc", "enc0", Pass, KeepsEverywhere))}, want: []string{"policy"}, verdict: Blocked},
		{name: "in, seen on its own alone", in: "tun0", under: map[string]Under{"tun0": {}}, ingress: []List{block(on("enc", "enc0", Pass, KeepsEverywhere))},
			want: []string{"policy"}, verdict: Blocked},
		{name: "in, not known where", in: "tun0", under: map[string]Under{"tun0": {In: "enc0", WhyIn: "both"}}, ingress: []List{block(on("enc", "enc0", Pass, KeepsEverywhere))},
			want: []string{"both"}, verdict: VerdictUnknown},

		{name: "out, a pass that covers", in: "lan0", out: "tun0", egress: []List{block(out("tun", "tun0", Pass, KeepsEverywhere))}, want: []string{"route", "tun"}, verdict: Passed},
		{name: "out, one that does not", in: "lan0", out: "tun0", egress: []List{block(out("tun", "tun0", Pass, KeepsHere))},
			want: []string{"route", "tun", "policy"}, verdict: Blocked},
		{name: "out, both pass", in: "lan0", out: "tun0", egress: []List{block(out("tun", "tun0", Pass, KeepsHere), out("enc", "enc0", Pass, KeepsHere))},
			want: []string{"route", "tun", "enc"}, verdict: Passed},
		{name: "out, blocked on its own", in: "lan0", out: "tun0", egress: []List{block(out("enc", "enc0", Pass, KeepsHere))}, want: []string{"route", "policy"}, verdict: Blocked},
		{name: "out, translated twice", in: "lan0", out: "tun0", egress: []List{
			nat(from("nat", "tun0", Rewrite{To: pfx("10.0.0.1/32")}), from("nat2", "enc0", Rewrite{To: pfx("10.0.0.2/32")})),
			block(out("tun", "tun0", Pass, KeepsEverywhere), out("enc", "enc0", Pass, KeepsEverywhere))}, want: []string{"route", "nat", "tun", "nat2", "enc"}, verdict: Passed},
		{name: "out, translated once", in: "lan0", out: "tun0", egress: []List{nat(from("nat", "tun0", Rewrite{To: pfx("10.0.0.1/32")})),
			block(out("tun", "tun0", Pass, KeepsEverywhere), out("enc", "enc0", Pass, KeepsHere))}, want: []string{"route", "nat", "tun", "enc"}, verdict: Passed},
		{name: "out, translated once, and covered on both", in: "lan0", out: "tun0", egress: []List{nat(from("nat", "tun0", Rewrite{To: pfx("10.0.0.1/32")})),
			block(out("tun", "tun0", Pass, KeepsEverywhere), out("enc", "enc0", Pass, KeepsEverywhere))}, want: []string{"route", "nat", "tun", "enc", WhyPassedTwice}, verdict: VerdictUnknown},
		{name: "out, translated once, and blocked under it", in: "lan0", out: "tun0", egress: []List{nat(from("nat", "tun0", Rewrite{To: pfx("10.0.0.1/32")})),
			block(out("tun", "tun0", Pass, KeepsEverywhere))}, want: []string{"route", "nat", "tun", "policy"}, verdict: Blocked},
		{name: "out, translated to what it has", in: "lan0", out: "tun0", egress: []List{nat(from("nat", "tun0", Rewrite{To: pfx("198.51.100.7/32")})),
			block(out("tun", "tun0", Pass, KeepsEverywhere))}, want: []string{"route", "nat", "tun"}, verdict: Passed},
		{name: "out, perhaps translated", in: "lan0", out: "tun0", egress: []List{nat(from("nat", "tun0", Rewrite{To: pfx("198.51.100.0/24")})),
			block(out("tun", "tun0", Pass, KeepsEverywhere))}, want: []string{"route", "nat", "tun", WhyMayNotChange}, verdict: VerdictUnknown},
		{name: "out, an open address translated by its host", in: "lan0", out: "tun0", egress: []List{
			nat(from("nat", "tun0", Rewrite{To: pfx("10.0.0.0/24")}), from("binat", "enc0", Rewrite{To: pfx("10.1.0.0/24"), KeepHost: true})),
			block(out("tun", "tun0", Pass, KeepsEverywhere), out("enc", "enc0", Pass, KeepsEverywhere))}, want: []string{"route", "nat", "tun", WhyAddress}, verdict: VerdictUnknown},
		{name: "out, dropped between the two", in: "lan0", out: "tun0", under: map[string]Under{"tun0": {Out: "enc0", WhyOut: "down"}},
			egress: []List{block(out("tun", "tun0", Pass, KeepsEverywhere))}, want: []string{"route", "tun", "down"}, verdict: VerdictUnknown},
		{name: "out, dropped though nothing is under it", in: "lan0", out: "tun0", under: map[string]Under{"tun0": {WhyOut: "down"}}, want: []string{"route", "down"}, verdict: VerdictUnknown},
		{name: "out, by a gateway of the way in", in: "lan0", ingress: []List{block(gw(on("lan", "lan0", Pass, KeepsHere), hop("tun0")))},
			egress: []List{block(out("tun", "tun0", Pass, KeepsHere))}, want: []string{"lan", "lan", "tun", "policy"}, verdict: Blocked},
		{name: "out, by a gateway of the way in, and remembered", in: "lan0", ingress: []List{block(gw(on("lan", "lan0", Pass, KeepsHere), hop("tun0")))},
			egress: []List{block(out("tun", "tun0", Pass, KeepsEverywhere))}, want: []string{"lan", "lan", "tun", WhyPassedTwice}, verdict: VerdictUnknown},
		{name: "out, by a gateway of the way out", in: "lan0", egress: []List{block(gw(out("wan", "wan0", Pass, KeepsHere), hop("tun0")))},
			want: []string{"route", "wan", "policy"}, verdict: Blocked},
		{name: "out, by a gateway away from it", in: "lan0", out: "tun0", egress: []List{block(gw(out("tun", "tun0", Pass, KeepsHere), hop("wan0")))},
			want: []string{"route", "tun"}, verdict: Passed},
		{name: "out, by one of two gateways", in: "lan0", egress: []List{block(gw(out("wan", "wan0", Pass, KeepsHere), hop("wan0"), hop("tun0")))},
			want: []string{"route", WhyOneOf}, verdict: VerdictUnknown},
		{name: "out, translated once, and covered under it alone", in: "lan0", out: "tun0", egress: []List{nat(from("nat", "tun0", Rewrite{To: pfx("10.0.0.1/32")})),
			block(out("tun", "tun0", Pass, KeepsHere), out("enc", "enc0", Pass, KeepsEverywhere))}, want: []string{"route", "nat", "tun", "enc"}, verdict: Passed},
		{name: "out, translated once, by a rule that keeps nothing else", in: "lan0", out: "tun0", egress: []List{nat(from("nat", "tun0", Rewrite{To: pfx("10.0.0.1/32")})),
			block(out("tun", "tun0", Pass, KeepsNothing), out("enc", "enc0", Pass, KeepsEverywhere))}, want: []string{"route", "nat", "tun", "enc", WhyPassedTwice}, verdict: VerdictUnknown},
		{name: "out, passed by its translation", in: "lan0", out: "tun0", egress: []List{nat(func() Rule {
			r := from("nat", "tun0", Rewrite{To: pfx("10.0.0.1/32")})
			r.SkipFilter = true
			return r
		}()), block(out("enc", "enc0", Pass, KeepsEverywhere))}, want: []string{"route", "nat", "enc", WhyPassedTwice}, verdict: VerdictUnknown},
		{name: "out, translated, and perhaps again", in: "lan0", out: "tun0", egress: []List{
			nat(from("nat", "tun0", Rewrite{To: pfx("10.0.0.1/32")}), from("nat2", "enc0", Rewrite{To: pfx("10.0.0.0/24")})),
			block(out("tun", "tun0", Pass, KeepsEverywhere), out("enc", "enc0", Pass, KeepsEverywhere))},
			want: []string{"route", "nat", "tun", "nat2", "enc", WhyPassedTwice}, verdict: VerdictUnknown},
		{name: "out, by a rule that keeps nothing", in: "lan0", out: "tun0", egress: []List{block(out("tun", "tun0", Pass, KeepsNothing), out("enc", "enc0", Pass, KeepsEverywhere))},
			want: []string{"route", "tun", "enc"}, verdict: Passed},
		{name: "out, by a gateway that is remembered", in: "lan0", out: "tun0", egress: []List{block(gw(out("tun", "tun0", Pass, KeepsEverywhere), hop("tun0")))},
			want: []string{"route", "tun", WhyPassedTwice}, verdict: VerdictUnknown},
		{name: "out, by a gateway under it", in: "lan0", out: "tun0", egress: []List{block(out("tun", "tun0", Pass, KeepsHere), gw(out("enc", "enc0", Pass, KeepsHere), hop("tun0")))},
			want: []string{"route", "tun", "enc", WhyPassedTwice}, verdict: VerdictUnknown},
		{name: "out, by a gateway under it, away from it", in: "lan0", out: "tun0", egress: []List{block(out("tun", "tun0", Pass, KeepsHere), gw(out("enc", "enc0", Pass, KeepsHere), hop("wan0")))},
			want: []string{"route", "tun", "enc"}, verdict: Passed},
		{name: "out, a later list's default forgets it", in: "lan0", out: "tun0", egress: []List{{Rules: []Rule{out("tun", "tun0", Pass, KeepsEverywhere)}, Default: Pass, DefaultID: "first"},
			{Rules: []Rule{out("enc", "enc0", Drop, KeepsNothing)}, Default: Pass, DefaultID: "second"}}, want: []string{"route", "tun", "second", "first", "enc"}, verdict: Blocked},
		{name: "in, not known where, without rules", in: "tun0", under: map[string]Under{"tun0": {WhyIn: "both"}}, want: []string{"route"}, verdict: Passed},
		{name: "the firewall's own", out: "tun0", egress: []List{block(out("tun", "tun0", Pass, KeepsHere))}, want: []string{"route", "tun", "policy"}, verdict: Blocked},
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
	way := []Addrs{at("<way>")}
	enc0 := []Names{{Any: []string{"enc0"}}}
	env := fakeEnv{sets: map[string][]string{"way@enc0": {"198.51.100.0/24"}}, routes: map[string]Route{"0.0.0.0/0": {ID: "route", Kind: RouteForward, Out: "tun1"}}}
	res, err := Simulate(&Ruleset{
		Ingress: []List{{Rules: []Rule{{ID: "in", Match: Match{In: enc0, Src: way}, Action: Pass}}, Default: Drop, DefaultID: "policy"}},
		Egress: []List{{Rules: []Rule{{ID: "first", Match: Match{Out: []Names{{Any: []string{"tun1"}}}}, Action: Pass},
			{ID: "out", Match: Match{In: enc0, Out: enc0, Src: way}, Action: Pass}}, Default: Drop, DefaultID: "policy"}},
		Under: map[string]Under{"tun0": {In: "enc0"}, "tun1": {Out: "enc0"}}}, env,
		Packet{In: "tun0", Proto: 50, Src: Endpoint{Addr: addr("198.51.100.7")}, Dst: Endpoint{Addr: addr("192.0.2.1")}})
	if err != nil || len(res.Steps) != 4 {
		t.Fatalf("got %+v, %v", res, err)
	}
	for i, want := range []struct{ rule, in string }{{"in", "enc0"}, {"route", "tun0"}, {"first", "tun0"}, {"out", "enc0"}} {
		if s := res.Steps[i]; s.Rule != want.rule || s.After.In != want.in {
			t.Errorf("step %d: got %s in on %s, want %+v", i, s.Rule, s.After.In, want)
		}
	}
}

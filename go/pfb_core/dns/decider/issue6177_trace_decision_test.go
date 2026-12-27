package decider

import (
	"net/netip"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Scenario (#6177): shop.example is a CNAME of tracker.example, which a feed blocks and which more than one rule allows, or allowed until a
// lock. The trace names the rule that decided, how strong it is, and whether it is a temporary one, in Baseline and in a policy.
func TestATraceNamesWhatDecidedATarget(t *testing.T) {
	const important, weak = "||tracker.example^$important", "@@||tracker.example^"
	for _, c := range []struct {
		what      string
		feed      []string
		whitelist []string
		unlocks   []dnsbl.Unlock
		want      NameTrace // without Match
	}{
		{"the user's allow of the name, beside a feed's too weak one of the target", []string{important, weak}, []string{"shop.example"}, nil,
			NameTrace{Permit: "shop.example", Strength: StrengthUser, StrengthName: "user"}},
		{"an unlock of the name, beside a feed's too weak allow of the target", []string{important, weak}, nil, []dnsbl.Unlock{{Domain: "shop.example"}},
			NameTrace{Permit: "shop.example", Strength: StrengthUser, StrengthName: "user", Temporary: "unlock"}},
		{"the user's allow of the target, unlocked too", []string{important}, []string{"tracker.example"}, []dnsbl.Unlock{{Domain: "tracker.example"}},
			NameTrace{Permit: "tracker.example", Strength: StrengthUser, StrengthName: "user"}},
		{"a feed's allow", []string{"||tracker.example^", weak}, nil, nil, NameTrace{Permit: ".tracker.example", Strength: StrengthFeed, StrengthName: "feed"}},
		{"a feed's block that a lock gives back", []string{important}, []string{"tracker.example"}, []dnsbl.Unlock{{Domain: "tracker.example", Lock: true}},
			NameTrace{Blocked: true, Strength: StrengthFeed, StrengthName: "feed", Temporary: "lock", Lock: "tracker.example"}},
		{"a feed's block that a lock of the name gives back", []string{important}, []string{"shop.example"}, []dnsbl.Unlock{{Domain: "shop.example", Lock: true}},
			NameTrace{Blocked: true, Strength: StrengthFeed, StrengthName: "feed", Temporary: "lock", Lock: "shop.example"}},
		{"a feed's block under a lock that gives nothing back", []string{important, weak}, nil, []dnsbl.Unlock{{Domain: "tracker.example", Lock: true}},
			NameTrace{Blocked: true, Strength: StrengthFeed, StrengthName: "feed", Lock: "tracker.example"}},
	} {
		inBaseline := baseline(c.feed...)
		inBaseline.dns["cnameValidation"], inBaseline.set.Whitelist = true, c.whitelist
		inPolicy := baseline().with(kid, layer("p.kid", c.feed, func(l *Layer) { l.DNS["cnameValidation"], l.Set.Whitelist = true, c.whitelist }))
		for where, b := range map[string]*layered{"Baseline": inBaseline, "a policy": inPolicy} {
			f := b.open(t)
			f.SetUnlocks(c.unlocks)
			tr := tracesIn(t, f, kid, "shop.example", RR_TYPE_A, upstream(t), func([]byte, netip.Addr) []string { return b.of[kid] })
			if len(tr.Aliases) != 1 {
				t.Fatalf("%s in %s: %s, want one target judged", c.what, where, said(tr))
			}
			got := tr.Aliases[0].NameTrace
			if got.Match == nil || got.Match.Entry != "tracker.example" {
				t.Errorf("%s in %s: the match is %+v", c.what, where, got.Match)
			}
			if got.Match = nil; got != c.want {
				t.Errorf("%s in %s:\n got %+v\nwant %+v", c.what, where, got, c.want)
			}
		}
	}
}

// Scenario (#6177): a policy's feed both blocks and permits tracker.example, the target of shop.example. The trace names that Permit, which
// decides whether or not an unlock would too, and names none where a lock of the name asked has the target blocked.
func TestATraceNamesAPolicysPermitOnlyWhereItDecides(t *testing.T) {
	b := baseline().with(kid, layer("p.kid", []string{"||tracker.example^", "@@||tracker.example^"}, func(l *Layer) { l.DNS["cnameValidation"] = true }))
	f := b.open(t)
	for _, c := range []struct {
		unlock dnsbl.Unlock
		want   NameTrace // without Match
	}{
		{dnsbl.Unlock{Domain: "tracker.example"}, NameTrace{Permit: ".tracker.example", Strength: StrengthFeed, StrengthName: "feed"}},
		{dnsbl.Unlock{Domain: "shop.example", Lock: true}, NameTrace{Blocked: true, Strength: StrengthFeed, StrengthName: "feed", Temporary: "lock", Lock: "shop.example"}},
	} {
		f.SetUnlocks([]dnsbl.Unlock{c.unlock})
		tr := tracesIn(t, f, kid, "shop.example", RR_TYPE_A, upstream(t), func([]byte, netip.Addr) []string { return b.of[kid] })
		if len(tr.Aliases) != 1 {
			t.Fatalf("%+v: %s, want one target judged", c.unlock, said(tr))
		}
		got := tr.Aliases[0].NameTrace
		if got.Match = nil; got != c.want {
			t.Errorf("%+v:\n got %+v\nwant %+v", c.unlock, got, c.want)
		}
	}
}

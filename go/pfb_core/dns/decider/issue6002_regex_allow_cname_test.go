package decider

import (
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Scenario (#6002): shop.example is a CNAME of tracker.example. An allow of shop.example covers tracker.example too when it is a regex that is
// no plain name, against the blocks that such an allow is as strong as, in Baseline and in a policy.
func TestARegexAllowOfTheNameAskedCoversItsCNAMETarget(t *testing.T) {
	const allow, target = `@@/^(shop)\.example$/`, "||tracker.example^"
	through := "tracker.example " + real
	for _, c := range []struct {
		what       string
		feed, user []string
		want       string
	}{
		{"no allow", []string{target}, nil, "block"},
		{"a feed's allow, a feed's block", []string{target, allow}, nil, through},
		{"the user's allow, a feed's block", []string{target}, []string{allow}, through},
		{"the user's allow, a feed's important block", []string{target + "$important"}, []string{allow}, through},
		{"the user's allow and block", nil, []string{target, allow}, through},
		{"a feed's allow, a feed's important block", []string{target + "$important", allow}, nil, "block"},
		{"a feed's allow, the user's block", []string{allow}, []string{target}, "block"},
		{"a feed's allow of the target, the user's allow of the name and block", []string{`@@/^(tracker)\.example$/`}, []string{target, allow}, through},
		{"an allow of another name", []string{target}, []string{`@@/^(shops)\.example$/`}, "block"},
	} {
		rules := func(s *dnsbl.Set) {
			user := feedOf("Custom", c.user...)
			user.Provenance = "user"
			s.Feeds = append(s.Feeds, feedOf("Rule", c.feed...), user)
		}
		inBaseline := baseline()
		inBaseline.dns["cnameValidation"] = true
		rules(&inBaseline.set)
		inPolicy := baseline()
		inPolicy.with(kid, layer("p.kid", nil, func(l *Layer) { l.DNS["cnameValidation"] = true; rules(&l.Set) }))
		for where, b := range map[string]*layered{"Baseline": inBaseline, "a policy": inPolicy} {
			f := b.open(t)
			for _, cache := range []string{"", " again"} {
				if got := asks(t, f, kid, "shop.example", RR_TYPE_A); got != c.want {
					t.Errorf("%s in %s%s: %s, want %s", c.what, where, cache, got, c.want)
				}
			}
			if got := asks(t, f, kid, "tracker.example", RR_TYPE_A); got != "block" {
				t.Errorf("%s in %s: tracker.example itself: %s, want a block", c.what, where, got)
			}
		}
	}
}

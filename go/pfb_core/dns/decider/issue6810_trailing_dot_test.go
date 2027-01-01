package decider

import (
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Scenario: an Adblock rule whose name ends in a dot, with no ^ or | behind it (issue #6810)
// GIVEN such a rule in a feed or a Custom List WHEN a name is asked THEN more labels must follow the dot, as AdGuard's syntax for DNS filters says: the
// rule takes in every name that goes on behind it, and never the bare name.
func TestANameThatEndsInADotGoesOn(t *testing.T) {
	matched := []string{"acrxnews.com", "www.acrxnews.com", "acrxnews.co.uk", "x.acrxnews.net", "www.acrxnews.example.org", "acrxnews.com.example.org"}
	others := []string{"myacrxnews.com", "acrxnews", "acrxnews-x.com"}
	for _, provenance := range []string{"", "user"} {
		for _, c := range []struct {
			rows          []string
			match, others string
		}{
			{[]string{"||acrxnews."}, "block", real},
			{[]string{"||AcrxNews. $important"}, "block", real},
			{[]string{"||acrxnews.", "||acrxnews.$badfilter"}, map[string]string{"": real, "user": "block"}[provenance], real}, // a $badfilter takes out no rule of the user
			{[]string{"||acrxnews.^"}, real, real},
			{[]string{"||com^", "/./", "@@||acrxnews."}, real, "block"},
		} {
			feed := contentOf("", "", "1", c.rows...)
			feed.Provenance = provenance
			b := baseline("unrelated.example")
			b.set.Feeds = append(b.set.Feeds, feed)
			wants := map[string]string{}
			for _, name := range matched {
				wants[name] = c.match
			}
			for _, name := range others {
				wants[name] = c.others
			}
			expectAsked(t, strings.Join(c.rows, " ")+" "+provenance, b.open(t), wants)
		}
	}
	expectAsked(t, "$important", baseline("||acrxnews.$important", "@@||acrxnews.com^", "||plain.", "@@||plain.com^").open(t), map[string]string{
		"acrxnews.com": "block", "plain.com": real, "plain.net": "block"})
	expectAsked(t, "a whole domain", baseline("||roblox.example.", "||ended.example.^", "||piped.example.|", "||kept.example^", "||kept.example.$badfilter").open(t), map[string]string{
		"cdn.roblox.example.edge.net": "block", "roblox.example": real, "ended.example": "block", "piped.example": "block",
		"kept.example": "block"}) // the rule with the dot is another one
}

// GIVEN names of one word and the starts of addresses WHEN a feed has them as rules THEN each that cannot be used is counted for the log.
func TestANameThatEndsInADotAndCannotBeUsedIsCounted(t *testing.T) {
	rows := []string{"||acrxnews", "||142.91.159.", "||.", "@@||acrxnews"}
	s := builtSnapshot(t, dnsbl.Set{BuiltinLogFlag: "1", Feeds: []dnsbl.Feed{feedOf("Base", rows...)}})
	n := 0
	for _, counts := range s.rejects {
		n += counts["shape"]
	}
	if n != len(rows) || s.entries()+s.allowRegexDB.len() != 0 {
		t.Errorf("%d counted, %d served; want %d and none", n, s.entries()+s.allowRegexDB.len(), len(rows))
	}
}

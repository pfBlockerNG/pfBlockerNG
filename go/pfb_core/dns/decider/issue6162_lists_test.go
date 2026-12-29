package decider

import (
	"slices"
	"strings"
	"testing"
)

// GIVEN TLD Allow, and a feed that blocks a name of a TLD it does not allow WHEN the user has a Custom Source on Permit for another name
// THEN the feed is still the one that is logged, as it was with the DNSBL Whitelist.
func TestASourceOnPermitLeavesTheLoggedFeedAlone(t *testing.T) {
	for content, row := range map[string]string{"": ".cdn.example", "tlds": "lan"} {
		b := baseline("ads.xyz", "cdn.example", "a.lan")
		b.policy["tldAllow"], b.policy["tldAllowGtld"] = true, listOf("tld", "example")
		b.set.Feeds = append(b.set.Feeds, contentOf(content, "permit", "1", row))
		f := b.open(t)
		if got := asks(t, f, other, "ads.xyz", RR_TYPE_A); got != "block" {
			t.Errorf("%q: ads.xyz = %s, want block", content, got)
		}
		if got := asks(t, f, other, map[string]string{"": "cdn.example", "tlds": "a.lan"}[content], RR_TYPE_A); got != real {
			t.Errorf("%q: the permitted name = %s, want %s", content, got, real)
		}
		b.rowsMu.Lock()
		if !slices.ContainsFunc(b.rows, func(row string) bool { return strings.Contains(row, "ads.xyz") && strings.Contains(row, "DNSBL_Base") }) {
			t.Errorf("%q: no row says that DNSBL_Base blocked ads.xyz: %q", content, b.rows)
		}
		b.rowsMu.Unlock()
	}
}

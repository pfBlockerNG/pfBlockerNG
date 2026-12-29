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

// GIVEN a Custom Source of domains with a regular expression among its lines, before a source of regular expressions
// WHEN both match a name THEN the source of regular expressions is the one that is logged, as the Regex List was.
func TestASourceOfPatternsIsReadBeforeThePatternsOfADomainSource(t *testing.T) {
	b := baseline()
	domains := contentOf("", "", "1", `/^ads\./`)
	domains.Name, domains.Group = "Typed", "DNSBL_Typed"
	b.set.Feeds = append(b.set.Feeds, domains, contentOf("regex", "", "1", `000001 ^ads\.xyz$`))
	if got := asks(t, b.open(t), other, "ads.xyz", RR_TYPE_A); got != "block" {
		t.Errorf("ads.xyz = %s, want block", got)
	}
	b.rowsMu.Lock()
	defer b.rowsMu.Unlock()
	if rows := strings.Join(b.rows, "\n"); !strings.Contains(rows, "DNSBL_Own") {
		t.Errorf("rows %q, want DNSBL_Own", rows)
	}
}

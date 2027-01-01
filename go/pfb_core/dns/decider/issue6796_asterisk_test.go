package decider

import (
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// expectAsked asks f for each name of wants.
func expectAsked(t *testing.T, label string, f *Frontend, wants map[string]string) {
	t.Helper()
	for name, want := range wants {
		if got := asks(t, f, other, name, RR_TYPE_A); got != want {
			t.Errorf("%s: %s = %s, want %s", label, name, got, want)
		}
	}
}

// Scenario: an Adblock rule with an asterisk in its name (issue #6796)
// GIVEN a rule with an asterisk, in a feed or a Custom List, WHEN a name is asked THEN the asterisk stands for any text, none and dots too, and the
// rule takes in the names below, as AdGuard's syntax for DNS filters says.
func TestAnAsteriskStandsForAnyTextOfAName(t *testing.T) {
	for _, c := range []struct {
		rule            string
		blocked, passed []string
	}{
		{"||ads*.example.com^", []string{"ads.example.com", "ads1.example.com", "x.ads1.example.com", "ads1.eu.example.com", "ADS1.example.com"},
			[]string{"example.com", "myads1.example.com", "ads1.example.com.other.net", "ads1.example.org", "ads1example.com"}},
		{"||st.ads*-now.com^", []string{"st.ads-now.com", "a.st.ads12-now.com"}, []string{"st.ad-now.com", "st.ads-now.com.net"}},
		{"||adservice.maps.*^", []string{"adservice.maps.com", "adservice.maps.co.uk", "x.adservice.maps.fr"}, []string{"adservice.maps", "maps.com"}},
		{"||shopoutlet*^", []string{"shopoutlet.com", "www.shopoutlet-uk.net"}, []string{"myshopoutlet.com"}},
		{"||shopoutlet*", []string{"shopoutlet.com"}, []string{"myshopoutlet.com"}},
		{"||pixel*.stats.", []string{"pixel1.stats.com", "pixel.stats.co.uk"}, []string{"pixel1.stats", "stats.com"}}, // no end: the name goes on
		{"||*cdn.example.com^", []string{"cdn.example.com", "mycdn.example.com", "a.b-cdn.example.com"}, []string{"cdn2.example.com"}},
		{"||*.example.com^", []string{"a.example.com", "b.a.example.com"}, []string{"example.com", "aexample.com"}},
		{"||a*.b*.example.com^", []string{"a1.b2.example.com", "a.x.b.example.com"}, []string{"b1.a2.example.com", "a1.example.com"}},
		{"||ab*ba.example.com^", []string{"abba.example.com", "abxba.example.com"}, []string{"aba.example.com"}}, // the pieces never share a letter
		{"||Track*.Example.com^|$important", []string{"track1.example.com"}, []string{"example.com"}},
	} {
		for _, provenance := range []string{"", "user"} {
			feed := contentOf("", "", "1", c.rule)
			feed.Provenance = provenance
			b := baseline("unrelated.example")
			b.set.Feeds = append(b.set.Feeds, feed)
			f := b.open(t)
			wants := map[string]string{}
			for _, name := range c.blocked {
				wants[name] = "block"
			}
			for _, name := range c.passed {
				wants[name] = real
			}
			expectAsked(t, c.rule+" "+provenance, f, wants)
		}
	}
}

// GIVEN names that a list blocks WHEN an exception has an asterisk THEN what it matches resolves, but not over $important unless it has that too.
func TestAnExceptionWithAnAsteriskOpensTheNames(t *testing.T) {
	b := baseline("||microsoftb2b.com^", "||t2.tracker.net^$important", "||exact1.example^", "||track*.example.org^",
		"@@||email.microsoft*.com^", "@@||t*.tracker.net^", "@@|exact*.example^|", "@@||track9*.example.org^$important")
	expectAsked(t, "exceptions", b.open(t), map[string]string{
		"email.microsoftb2b.com": real, "a.email.microsoftb2b.com": real, "microsoftb2b.com": "block",
		"t2.tracker.net":     "block",
		"exact1.example":     real, // from the start to the end of the name alone
		"a.exact1.example":   "block",
		"track1.example.org": "block", "track91.example.org": real,
	})

	b = baseline("||ads1.example^$important", "||ads2.example^")
	b.set.Feeds = append(b.set.Feeds, contentOf("", "permit", "1", "||ads1*.example^", "@@||ads2*.example^"))
	expectAsked(t, "a Custom List on Permit", b.open(t), map[string]string{"ads1.example": real, "x.ads1.example": real, "ads2.example": real})
}

// GIVEN rules with an asterisk WHEN a feed has the same rule with $badfilter THEN it takes out that rule alone; $important wins over an exception.
func TestTheOptionsOfARuleWithAnAsterisk(t *testing.T) {
	b := baseline("||gone*.example^", "||kept*.example^", "@@||open*.example^", "||open1.example^", "||strong*.example^$important", "@@||strong1.example^",
		"||below.example^", "||*.sub.example^")
	b.set.Feeds = append(b.set.Feeds, feedOf("Other", "||gone*.example^$badfilter", "@@||kept*.example^$badfilter", "@@||open*.example^$badfilter",
		"||*.sub.example^$badfilter"))
	expectAsked(t, "options", b.open(t), map[string]string{
		"gone1.example": real, "kept1.example": "block", "open1.example": "block", "strong1.example": "block", "a.sub.example": real})
}

// GIVEN a rule with an asterisk WHEN it blocks THEN the log names its feed, its group and the rule, and the answer is that of the group.
func TestABlockByARuleWithAnAsteriskNamesItsFeed(t *testing.T) {
	b := baseline("unrelated.example", "||ads*.example.com^")
	f := b.open(t)
	expectAsked(t, "log", f, map[string]string{"ads1.example.com": "block"})
	b.rowsMu.Lock()
	defer b.rowsMu.Unlock()
	if !slices.ContainsFunc(b.rows, func(row string) bool {
		return strings.Contains(row, "Base#ads*.example.com") && strings.Contains(row, b.set.Feeds[0].Group)
	}) {
		t.Errorf("rows %q, want one of the feed Base#ads*.example.com and its group %s", b.rows, b.set.Feeds[0].Group)
	}
}

// GIVEN a feed with more rules with an asterisk than it may have regular expressions WHEN it is built THEN all are served and it is over no limit
// of expressions, nor named as slow; its expressions stay.
func TestRulesWithAnAsteriskUseNoneOfTheLimitsOfExpressions(t *testing.T) {
	rows := []string{`/^ads[0-9]+\./`}
	for i := range regexrules.REGEX_FEED_MAX_RULES + 1 {
		rows = append(rows, "||ads*."+strings.Repeat("a", 1+i%60)+"."+strings.Repeat("b", 1+i/60%60)+"."+strings.Repeat("c", 1+i/3600)+".example^")
	}
	set := capSet("", rows)
	refused, heavy := RegexFeedReport(set, false)
	if len(refused) != 0 || len(heavy) != 0 {
		t.Errorf("refused %+v, slow %+v; want neither", refused, heavy)
	}
	if s := builtSnapshot(t, set); s.regexDB.len() != len(rows) || s.regexes() != 1 {
		t.Errorf("%d rules served, %d of them expressions; want %d and 1", s.regexDB.len(), s.regexes(), len(rows))
	}
}

// GIVEN rules with an asterisk that no name can match, or that would match every name, WHEN they are built THEN each is counted for the log.
func TestARuleWithAnAsteriskThatCannotBeUsedIsCounted(t *testing.T) {
	rows := []string{"||*^", "||*.*^", "||ads*.exa mple.com^", "||ads*..example.com^", "||ads*.müller*.de^", "||10.0.*^", "@@||*^", "||*.loan^",
		"||" + strings.Repeat("a", 64) + "*.example^"}
	s := builtSnapshot(t, dnsbl.Set{BuiltinLogFlag: "1", Feeds: []dnsbl.Feed{feedOf("Base", rows...)}})
	n := 0
	for _, counts := range s.rejects {
		n += counts["shape"] + counts["wire_cap"]
	}
	if n != len(rows) || s.regexDB.len()+s.allowRegexDB.len()+s.entries() != 0 {
		t.Errorf("%d counted, %d served; want %d and none", n, s.regexDB.len()+s.allowRegexDB.len()+s.entries(), len(rows))
	}
}

// GIVEN an exception for one name and the same one for the names below too WHEN a feed has both THEN both hold, whichever comes first.
func TestAnExactExceptionWithAnAsteriskHidesNoWiderOne(t *testing.T) {
	expectAsked(t, "both", baseline("||example^", "@@|ok*.example^|", "@@||ok*.example^").open(t), map[string]string{"ok1.example": real, "a.ok1.example": real})
}

// GIVEN two of the same rule in one feed WHEN the stronger comes second THEN the name has the stronger one.
func TestTheStrongerOfTwoEqualRulesWithAnAsteriskHolds(t *testing.T) {
	for _, rows := range [][]string{{"||ads*.example^", "||ads*.example^$important"}, {"||ads*.example^$important", "||ads*.example^"}} {
		expectAsked(t, strings.Join(rows, " "), baseline(append(rows, "@@||ads1.example^")...).open(t), map[string]string{"ads1.example": "block"})
	}
}

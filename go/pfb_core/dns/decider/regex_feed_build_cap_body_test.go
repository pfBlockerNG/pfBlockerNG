package decider

import (
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// The caps judge the body the build serves for a name, the last feed's rows, not a feed's own rows: a deny feed whose
// own rows are within the caps serves none of the body's regex rules when the body of its name is over one.
func TestTheFeedCapsJudgeTheBodyOfTheNameNotAFeedsOwnRows(t *testing.T) {
	set := dnsbl.Set{BuiltinLogFlag: "1", Feeds: []dnsbl.Feed{
		{Name: "X", Group: "DNSBL_A", LogFlag: "1", Rows: []string{"ads.example", `/\x{4E00}[0-9]/`}},
		{Name: "X", Group: "DNSBL_B", LogFlag: "1", Mode: "permit",
			Rows: append([]string{"ads.example"}, manyRegexRows(regexrules.REGEX_FEED_MAX_RULES+1)...)},
	}}
	if n := builtSnapshot(t, set).regexDB.len(); n != 0 {
		t.Errorf("the build serves %d regex rules of X; want none, the body of X is over the rule cap", n)
	}
}

// The heavy-feed warning counts what the build serves: a deny feed over a cap serves no regex rule, so it is not warned
// of as heavy (it is refused instead).
func TestAFeedOverACapIsNotWarnedOfAsHeavy(t *testing.T) {
	if heavy := HeavyRegexFeeds(capSet("deny", manyRegexRows(regexrules.REGEX_FEED_MAX_RULES+1)), false); len(heavy) != 0 {
		t.Errorf("HeavyRegexFeeds = %+v; want none, the feed's regex rules are not served", heavy)
	}
}

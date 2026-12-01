package decider

import (
	"slices"
	"testing"
)

// The decider admits a regex rule when RE2 compiles it (#4322): RE2 matches in time linear in the name, so no pattern is
// too costly to match, and the backtracking-cost gate written for Python's re no longer stands between a rule and the
// rules served. A pattern RE2 refuses (a lookahead, a backreference) is still dropped.
func TestARegexRuleIsServedWhenRE2CompilesIt(t *testing.T) {
	costly := "^[a-z]{1,255}[a-z]{1,255}[a-z]{1,255}x"
	unanchored := "(a|aa)+b"
	lookahead := "^(?=ads)ads\\.example$"
	custom := bldList{"Custom", []string{"/" + costly + "/", "/" + unanchored + "/", "/" + lookahead + "/"}}
	_, served := bldPatterns(bldRegexBuild(t, false, []string{"Custom"}, custom).userRegexDB)
	if !slices.Equal(served, []string{costly, unanchored}) {
		t.Errorf("user rules served = %q; want every rule RE2 compiles, and only those", served)
	}
	feed := bldList{"Feed", []string{"/" + costly + "/", "/" + lookahead + "/"}}
	_, served = bldPatterns(bldRegexBuild(t, false, nil, feed).regexDB)
	if !slices.Equal(served, []string{costly}) {
		t.Errorf("feed rules served = %q; want the one RE2 compiles", served)
	}
}

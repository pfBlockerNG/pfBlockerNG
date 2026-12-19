package decider

import (
	"slices"
	"strings"
	"testing"
)

// The decider admits a regex rule when RE2 compiles it (#4322): RE2 matches in time linear in the name, so no pattern is
// too costly to match, and the backtracking-cost gate written for Python's re no longer stands between a rule and the
// rules served. A pattern RE2 refuses (a lookahead, a backreference) is still dropped.
func TestARegexRuleIsServedWhenRE2CompilesIt(t *testing.T) {
	costly := "^(a+)+[a-z]{1,63}x"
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

// A CNAME target is decoded label-verbatim, so a label may carry a newline octet. A feed block rule covering a domain and its
// subdomains still blocks that target: '.' in a served rule crosses a newline, not only an ordinary octet.
func TestAFeedBlockRuleMatchesACnameTargetWithANewlineInALabel(t *testing.T) {
	const rule = `/^(.+\.)?track(er|ing)\.adnet\.example$/`
	result := bldRegexBuild(t, false, nil, bldList{"Feed", []string{rule}})
	if result.regexDB.len() != 1 {
		t.Fatalf("the rule did not reach regexDB as a regex (len %d)", result.regexDB.len())
	}
	// rr_data: the 2-byte RDATA length, then <first>.tracker.adnet.example. as labels
	target := func(first string) string {
		b := []byte{0, 0}
		for _, l := range []string{first, "tracker", "adnet", "example"} {
			b = append(b, byte(len(l)))
			b = append(b, l...)
		}
		return convertOther(append(b, 0))
	}
	match := func(name string) bool {
		scan := newRegexScan(newRegexRuntime(), "DNSBL_Regex", false)
		n, _ := firstRegexMatch(result.regexDB, name, &scan)
		return n != ""
	}
	if control := target("x"); !match(control) {
		t.Fatalf("control: CNAME target %q not blocked by %s", control, rule)
	}
	newlined := target("x\n")
	if newlined != "x\n.tracker.adnet.example" {
		t.Fatalf("convertOther = %q; want the label kept verbatim", newlined)
	}
	if !match(newlined) {
		t.Errorf("CNAME target %q is not blocked by %s; want it blocked like %q", newlined, rule, target("x"))
	}
}

// Allow rules compile with the same flags as block rules: case-insensitive, '.' crossing a newline. A feed allow rule and a
// Custom_List allow rule each match a name whose label holds a newline, as the block rules beside them do, so a rule set
// treats such a name the same way whichever side lists it.
func TestAnAllowRuleCompilesWithTheSameFlagsAsABlockRule(t *testing.T) {
	lines := []string{`/^(.+\.)?block(ed|er)\.example$/`, `@@/^(.+\.)?allow(ed|er)\.example$/`}
	result := bldRegexBuild(t, false, []string{"Custom"}, bldList{"Feed", lines}, bldList{"Custom", lines})
	for _, c := range []struct {
		table string
		db    *regexDB
		name  string
	}{
		{"regexDB", result.regexDB, "x\n.blocked.example"},
		{"allowRegexDB", result.allowRegexDB, "x\n.allowed.example"},
		{"userRegexDB", result.userRegexDB, "x\n.blocked.example"},
		{"userAllowRegexDB", result.userAllowRegexDB, "x\n.allowed.example"},
	} {
		if c.db.len() != 1 {
			t.Fatalf("%s holds %d rules, want 1", c.table, c.db.len())
		}
		for rule, entry := range c.db.items() {
			if !strings.HasPrefix(entry.re.String(), "(?is)") {
				t.Errorf("%s %s compiles as %s; want the (?is) flags", c.table, rule, entry.re)
			}
			if !entry.re.MatchString(c.name) || !entry.re.MatchString(strings.ToUpper(c.name)) {
				t.Errorf("%s %s does not match %q in either case; want a match", c.table, rule, c.name)
			}
		}
	}
}

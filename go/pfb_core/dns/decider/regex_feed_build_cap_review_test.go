package decider

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// rowsOfInsts is served regex rows whose instructions add up to exactly insts.
func rowsOfInsts(t *testing.T, insts int) []string {
	t.Helper()
	var rows []string
	for insts > 0 {
		n := min(insts, 999)
		var rule string
		for pad := range 1000 {
			candidate := fmt.Sprintf(`x%d[0-9]%s`, len(rows), strings.Repeat("a", pad))
			if p, err := regexrules.Measure(candidate, false); err == nil && p.Insts == n {
				rule = candidate
				break
			}
		}
		if rule == "" {
			t.Fatalf("no rule of %d instructions", n)
		}
		rows, insts = append(rows, "/"+rule+"/"), insts-n
	}
	return rows
}

// The build keeps one body per feed name, the last feed's rows. Two feeds of one name are judged on that body: a deny
// feed beside a permit feed of its name serves none of the body's regex rules when it is over a cap, and two deny feeds
// of one name are named once.
func TestTwoFeedsOfOneNameAreCappedOnTheBodyTheBuildServes(t *testing.T) {
	over := manyRegexRows(regexrules.REGEX_FEED_MAX_RULES + 1)
	cases := map[string][2]string{"deny, then permit": {"deny", "permit"}, "deny, then deny": {"deny", "deny"}}
	for name, modes := range cases {
		set := dnsbl.Set{BuiltinLogFlag: "1", Feeds: []dnsbl.Feed{
			{Name: "X", Group: "DNSBL_A", LogFlag: "1", Mode: modes[0], Rows: append([]string{"ads.example"}, over...)},
			{Name: "X", Group: "DNSBL_B", LogFlag: "1", Mode: modes[1], Rows: append([]string{"ads.example"}, over...)},
		}}
		if n := builtSnapshot(t, set).regexDB.len(); n != 0 {
			t.Errorf("%s: the build serves %d regex rules of X; want none", name, n)
		}
		if refused := RegexCapRefusals(set); len(refused) != 1 || refused[0].Feed != "X" {
			t.Errorf("%s: RegexCapRefusals = %+v; want X named once", name, refused)
		}
	}
}

// The instruction ceiling is inclusive, as at parse: a deny feed of exactly 50,000 instructions is served whole, one of
// 50,001 serves none of its regex rules.
func TestTheBuildInstructionCeilingIsInclusive(t *testing.T) {
	at := rowsOfInsts(t, regexrules.REGEX_FEED_MAX_INSTS)
	n := builtSnapshot(t, capSet("deny", at)).regexDB.len()
	if n != len(at) || len(RegexCapRefusals(capSet("deny", at))) != 0 {
		t.Errorf("a deny feed at the ceiling serves %d of %d regex rules; want all, and no refusal", n, len(at))
	}
	past := rowsOfInsts(t, regexrules.REGEX_FEED_MAX_INSTS+1)
	if n := builtSnapshot(t, capSet("deny", past)).regexDB.len(); n != 0 {
		t.Errorf("a deny feed one instruction past the ceiling serves %d regex rules; want none", n)
	}
}

// A Custom_List is held to the caps at build as at parse, and its refusal says it is the custom list.
func TestACustomListOverACapIsCappedAtBuild(t *testing.T) {
	set := dnsbl.Set{BuiltinLogFlag: "1", Feeds: []dnsbl.Feed{{Name: "G_custom", Group: "DNSBL_G", LogFlag: "1",
		Provenance: "user", Rows: append([]string{"ads.example"}, manyRegexRows(regexrules.REGEX_FEED_MAX_RULES+1)...)}}}
	if n := builtSnapshot(t, set).userRegexDB.len(); n != 0 {
		t.Errorf("the Custom_List serves %d regex rules; want none", n)
	}
	if refused := RegexCapRefusals(set); len(refused) != 1 || !refused[0].Custom {
		t.Errorf("RegexCapRefusals = %+v; want G_custom named as a custom list", refused)
	}
}

// The RAM gate counts an entry only for a row the build keeps: the regex rows of a feed over a cap count none.
func TestTheRAMGateCountsNoEntryForARegexRowNotServed(t *testing.T) {
	if _, entries := snapshotRetainedBytes(capSet("deny", manyRegexRows(regexrules.REGEX_FEED_MAX_RULES+1)), nil, false,
		1<<62); entries != 1 {
		t.Errorf("the gate counts %d entries; want 1, the feed's domain row", entries)
	}
}

// One snapshot write measures each feed regex rule once for the feed caps, however many of its steps (the RAM gate,
// the build) read them; one report of the feeds over a cap and of the heavy feeds measures each once too.
func TestTheFeedCapsMeasureEachRuleOncePerPass(t *testing.T) {
	rows := manyRegexRows(100)
	calls := 0
	saved := measureFeedRegex
	t.Cleanup(func() { measureFeedRegex = saved })
	measureFeedRegex = func(pattern string, capped bool) (regexrules.Program, error) {
		calls++
		return saved(pattern, capped)
	}
	bldCaptureLog(t)
	dns, policy := coretest.Settings()
	if _, err := WriteSnapshot(filepath.Join(t.TempDir(), "dnsbl.snapshot"), capSet("deny", rows), dns, policy); err != nil {
		t.Fatal(err)
	}
	if calls != len(rows) {
		t.Errorf("WriteSnapshot measured %d rules for the feed caps; want each of %d once", calls, len(rows))
	}
	calls = 0
	RegexFeedReport(capSet("deny", rows), false)
	if calls != len(rows) {
		t.Errorf("RegexFeedReport measured %d rules for the feed caps; want each of %d once", calls, len(rows))
	}
}

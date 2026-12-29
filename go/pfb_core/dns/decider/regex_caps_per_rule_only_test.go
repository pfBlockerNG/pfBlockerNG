package decider

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// wideRule is a legal rule of 999 instructions: sixty of them add up to about 60,000.
const wideRule = `(?:\w?){498}!`

// A feed's regex rules are judged one by one, never against the rules before them: a feed of 60 rules of 999 instructions
// serves all 60 at build, in its block table and in its allow table alike, and the log names no budget.
func TestAFeedServesEveryRuleWithinTheRuleCapsAtBuild(t *testing.T) {
	out := bldCaptureLog(t)
	for _, kind := range []string{DNSBL_KIND_BLOCK, DNSBL_KIND_ALLOW} {
		var rules []regexRule
		for range 60 {
			rules = append(rules, regexRule{pattern: wideRule, kind: kind, feed: "Wide"})
		}
		if _, admitted := dnsblCompileRegexRules(rules, false); admitted != 60 {
			t.Errorf("dnsblCompileRegexRules(60 %s rules of 999 instructions) served %d; want all 60", kind, admitted)
		}
	}
	if log := out.String(); strings.Contains(log, "budget") {
		t.Errorf("log = %q; want no budget named", log)
	}
}

// The user's regular expressions are judged rule by rule too: 60 rules of 999 instructions are all served.
func TestTheUsersRegularExpressionsServeEveryRuleWithinTheRuleCaps(t *testing.T) {
	var entries []userRegexEntry
	for i := range 60 {
		entries = append(entries, userRegexEntry{name: fmt.Sprintf("r%d", i), pattern: wideRule})
	}
	if got := dnsblCompileUserRegex(entries, false).len(); got != 60 {
		t.Errorf("dnsblCompileUserRegex(60 rules of 999 instructions) served %d; want all 60", got)
	}
}

// Core's load serves what the build wrote, rule by rule: 60 rules of 999 instructions in one feed, in each table, and in
// the Regex List, all load.
func TestCoresLoadServesEveryRuleWithinTheRuleCaps(t *testing.T) {
	s := newSnapshot()
	for i := range 60 {
		for _, table := range []*regexDB{s.regexDB, s.allowRegexDB, s.userAllowRegexDB} {
			table.set(fmt.Sprintf("Wide#%d", i), &regexEntry{re: regexp.MustCompile("(?is)" + wideRule), band: PRIO_FEED_BLOCK,
				groupOwner: "DNSBL_W", groupOrigin: "custom"})
		}
		s.userRegexDB.set(fmt.Sprintf("list%d", i), &regexEntry{re: regexp.MustCompile("(?is)" + wideRule),
			band: PRIO_USER_BLOCK, groupOwner: "DNSBL_Regex", groupOrigin: "builtin"})
	}
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	if err := writeSnapshotFile(path, s); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadSnapshotFile(path)
	if err != nil {
		t.Fatalf("loadSnapshotFile = %v", err)
	}
	for name, got := range map[string]int{"feed block": loaded.regexDB.len(), "feed allow": loaded.allowRegexDB.len(),
		"user allow": loaded.userAllowRegexDB.len(), "user block": loaded.userRegexDB.len()} {
		if got != 60 {
			t.Errorf("loaded %d %s rules; want all 60", got, name)
		}
	}
}

// The RAM gate charges every rule the build serves its compiled program: a feed of 50 rules of 999 instructions (within
// the feed's instruction ceiling) and a Custom Source of 60 such rules cost 110 programs beside the rows.
func TestTheRAMGateChargesEveryRuleTheBuildServes(t *testing.T) {
	rows, userRegex := make([]string, 50), make([]string, 60)
	for i := range rows {
		rows[i] = fmt.Sprintf("/%s/", wideRule)
	}
	for i := range userRegex {
		userRegex[i] = fmt.Sprintf("%06d %s", i+1, wideRule)
	}
	set := dnsbl.Set{BuiltinLogFlag: "1", Feeds: []dnsbl.Feed{{Name: "Wide", Group: "DNSBL_W", LogFlag: "1", Rows: rows}, contentOf("regex", "", "1", userRegex...)}}
	retained, entries := snapshotRetainedBytes(set, false, 1<<40)
	if want := uint64(entries)*RELOAD_BYTES_PER_ENTRY + 110*regexrules.RetainedBytes(wideRule, false); retained != want {
		t.Errorf("snapshotRetainedBytes = %d; want %d: all 110 rules' programs and the rows", retained, want)
	}
}

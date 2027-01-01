package feedrun

import (
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
)

// countMeasures has the parse stage count the regex rules it measures, for the length of the test.
func countMeasures(t *testing.T) *atomic.Int64 {
	t.Helper()
	var n atomic.Int64
	before := measureRegex
	measureRegex = func(pattern string, capped bool) (regexrules.Program, error) {
		n.Add(1)
		return regexrules.Measure(pattern, capped)
	}
	t.Cleanup(func() { measureRegex = before })
	return &n
}

// Measuring a rule costs a parse, so the stage measures only rules whose instructions can still decide the download: none
// of a permit feed, whose rules the decider never compiles, and none past the rule cap, which refuses the download anyway:
// a deny feed over the cap has exactly its first 10,000 rules measured.
func TestTheParseStageMeasuresOnlyTheRulesThatCount(t *testing.T) {
	for _, tc := range []struct {
		name   string
		permit bool
		rules  int
		want   int64
	}{
		{"a permit feed", true, 10_001, 0},
		{"a deny feed past the rule cap", false, 10_500, regexrules.REGEX_FEED_MAX_RULES},
	} {
		measured := countMeasures(t)
		stage, _, source := localStage(t)
		feed := testFeed("dnsbl", "enabled", "auto", "file://"+source)
		feed.Denies = !tc.permit
		writeFile(t, source, regexRules(tc.rules))
		runs(stage, feed, "none")
		if got := measured.Load(); got != tc.want {
			t.Errorf("%s of %d regex rules: %d rules measured; want %d", tc.name, tc.rules, got, tc.want)
		}
	}
}

// A Custom_List over the instruction ceiling is refused as the list the admin wrote, not a download.
func TestACustomListOverTheInstructionCeilingIsRefusedAsTheList(t *testing.T) {
	var b strings.Builder
	b.WriteString("[Adblock Plus 2.0]\n")
	for i := range 51 { // 50,949 instructions in 51 rules
		fmt.Fprintf(&b, "/(?:\\w?){498}\\x{%X}/\n", 0x4E00+i)
	}
	stage, _, source := localStage(t)
	feed := testFeed("dnsbl", "enabled", "auto", "file://"+source)
	feed.Origin, feed.Text, feed.Source = feedset.Typed, b.String(), ""
	for _, feed.Denies = range []bool{true, false} { // its rules work on Permit too (issue #6787)
		got := runs(stage, feed, "none")
		if got.Reason != "regex_cap_exceeded" || !strings.Contains(got.Detail, "the Custom List holds regex rules of 50949 instructions") {
			t.Errorf("Run(a custom list over the instruction ceiling), Denies %t = %+v; want it refused, the reason naming the custom list", feed.Denies, got)
		}
	}
}

package decider

import (
	"fmt"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// manyRegexRows is n distinct regex rows of 4 instructions each, as a feed stages them: a rune and a digit class, so
// that 10,000 of them stay under the instruction ceiling and the rule cap is what they meet.
func manyRegexRows(n int) []string {
	rows := make([]string, n)
	for i := range rows {
		rows[i] = fmt.Sprintf(`/\x{%x}[0-9]/`, 0x4E00+i)
	}
	return rows
}

// wideRegexRows is rows of heavy rules, fewer than the rule cap, whose instructions in all are over the ceiling.
func wideRegexRows(t *testing.T) []string {
	t.Helper()
	var rows []string
	insts := 0
	for i := 0; insts <= regexrules.REGEX_FEED_MAX_INSTS; i++ {
		rule := fmt.Sprintf(`%s%d`, heavyRule, i%10)
		p, err := regexrules.Measure(rule, false)
		if err != nil {
			t.Fatalf("Measure(%s) = %v; the test needs a served rule", rule, err)
		}
		rows, insts = append(rows, "/"+rule+"/"), insts+p.Insts
	}
	if len(rows) > regexrules.REGEX_FEED_MAX_RULES {
		t.Fatalf("%d rows; the test needs fewer than the rule cap", len(rows))
	}
	return rows
}

// builtSnapshot is the snapshot of set with Core's default settings.
func builtSnapshot(t *testing.T, set dnsbl.Set) *snapshot {
	t.Helper()
	bldCaptureLog(t)
	dns, policy := coretest.Settings()
	settings, tables, err := (&pfbUnbound{}).settingsFromProjections(dns, policy, "")
	if err != nil {
		t.Fatal(err)
	}
	s, err := snapshotFromSet(set, settings, tables.userRegexDB)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// capSet is one feed of mode with a domain row and rows.
func capSet(mode string, rows []string) dnsbl.Set {
	return dnsbl.Set{BuiltinLogFlag: "1", Feeds: []dnsbl.Feed{
		{Name: "Rx", Group: "DNSBL_R", LogFlag: "1", Mode: mode, Rows: append([]string{"ads.example"}, rows...)},
	}}
}

// The parse stage does not hold a permit feed to the regex caps, so a feed turned from permit to deny can still hold
// the list it staged as permit: over the rule cap or the instruction ceiling. The build serves none of such a deny
// feed's regex rules; its other rows are served.
func TestTheBuildServesNoRegexRuleOfADenyFeedOverACap(t *testing.T) {
	for name, rows := range map[string][]string{
		"over the rule cap":            manyRegexRows(regexrules.REGEX_FEED_MAX_RULES + 1),
		"over the instruction ceiling": wideRegexRows(t),
	} {
		t.Run(name, func(t *testing.T) {
			s := builtSnapshot(t, capSet("deny", rows))
			if n := s.regexDB.len(); n != 0 {
				t.Errorf("the deny feed serves %d regex rules; want none, the feed is %s", n, name)
			}
			if _, ok := s.dataDB["ads.example"]; !ok {
				t.Errorf("ads.example is not blocked; want the feed's other rows served")
			}
		})
	}
}

// At the caps a deny feed serves every regex rule, as the parse stage accepts it.
func TestTheBuildServesADenyFeedAtTheRuleCap(t *testing.T) {
	if n := builtSnapshot(t, capSet("deny", manyRegexRows(regexrules.REGEX_FEED_MAX_RULES))).regexDB.len(); n !=
		regexrules.REGEX_FEED_MAX_RULES {
		t.Errorf("the deny feed at the rule cap serves %d regex rules; want all %d", n, regexrules.REGEX_FEED_MAX_RULES)
	}
}

// A permit feed stays exempt from the regex caps at build, as at parse: its rows are allows, served whatever its regex
// rows count.
func TestTheBuildServesAPermitFeedOverTheRegexCaps(t *testing.T) {
	s := builtSnapshot(t, capSet("permit", manyRegexRows(regexrules.REGEX_FEED_MAX_RULES+1)))
	if _, ok := s.whiteDB["ads.example"]; !ok {
		t.Errorf("ads.example is not allowed; want the permit feed served")
	}
	if refused := RegexCapRefusals(capSet("permit", manyRegexRows(regexrules.REGEX_FEED_MAX_RULES+1))); len(refused) != 0 {
		t.Errorf("RegexCapRefusals(a permit feed) = %+v; want none", refused)
	}
}

// The RAM gate charges what the build serves: nothing for the regex rules of a deny feed over a cap.
func TestTheRAMGateChargesNoRegexRuleOfADenyFeedOverACap(t *testing.T) {
	over := capSet("deny", manyRegexRows(regexrules.REGEX_FEED_MAX_RULES+1))
	gate, build := gateAndBuildCharges(t, over)
	if gate != 0 || build != 0 {
		t.Errorf("gate charge %d, build charge %d; want 0 for a feed whose regex rules are not served", gate, build)
	}
}

// The feeds whose regex rules the build serves none of are named, with their counts, for the Update to report: the rule
// count of every regex row, and the instructions of the first REGEX_FEED_MAX_RULES, as the parse stage counts them.
func TestTheFeedsOverARegexCapAreNamed(t *testing.T) {
	refused := RegexCapRefusals(capSet("deny", manyRegexRows(regexrules.REGEX_FEED_MAX_RULES+1)))
	if len(refused) != 1 || refused[0].Feed != "Rx" || refused[0].Rules != regexrules.REGEX_FEED_MAX_RULES+1 {
		t.Errorf("RegexCapRefusals(a deny feed over the rule cap) = %+v; want Rx with %d rules", refused,
			regexrules.REGEX_FEED_MAX_RULES+1)
	}
	if refused := RegexCapRefusals(capSet("deny", manyRegexRows(regexrules.REGEX_FEED_MAX_RULES))); len(refused) != 0 {
		t.Errorf("RegexCapRefusals(a deny feed at the rule cap) = %+v; want none", refused)
	}
	if refused := RegexCapRefusals(capSet("deny", wideRegexRows(t))); len(refused) != 1 ||
		refused[0].Insts <= regexrules.REGEX_FEED_MAX_INSTS {
		t.Errorf("RegexCapRefusals(a deny feed over the instruction ceiling) = %+v; want Rx with its instructions", refused)
	}
}

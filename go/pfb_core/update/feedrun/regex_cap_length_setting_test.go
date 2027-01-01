package feedrun

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
)

// longRules is an Adblock list of one short regex rule and of regex rules over the opt-in 200-character cap ("Limit Regex
// Length to 200 Characters"), of more than the 50,000-instruction ceiling per feed in all.
func longRules(t *testing.T) string {
	t.Helper()
	var b strings.Builder
	b.WriteString("[Adblock Plus 2.0]\n/^short[0-9]\\.example$/\n")
	for i, insts := 0, 0; insts <= regexrules.REGEX_FEED_MAX_INSTS; i++ {
		rule := fmt.Sprintf(`(?:\w?){498}\x{%X}`, 0x4E00+i) + strings.Repeat("b", 190)
		p, err := regexrules.Measure(rule, false)
		if err != nil || utf8.RuneCountInString(rule) <= regexrules.REGEX_STATIC_LEN_CAP {
			t.Fatalf("Measure(%s) = %+v, %v; the test needs a served rule over the length cap", rule, p, err)
		}
		if _, err := regexrules.Measure(rule, true); err == nil {
			t.Fatalf("Measure(%s, capped) = nil; the test needs a rule the length cap refuses", rule)
		}
		insts += p.Insts
		fmt.Fprintf(&b, "/%s/\n", rule)
	}
	return b.String()
}

// With the opt-in length cap on, the decider serves no rule over 200 characters, so such a rule adds no instructions to
// its feed's ceiling: a download whose long rules are over the ceiling is parsed with the cap on, and refused with it off.
func TestTheOptInLengthCapIsMetAtTheInstructionCeiling(t *testing.T) {
	for _, capped := range []bool{true, false} {
		stage, _, source := localStage(t)
		stage.RegexCap = capped
		feed := testFeed("dnsbl", "enabled", "auto", "file://"+source)
		writeFile(t, source, longRules(t))
		got := runs(stage, feed, "none")
		if capped && got.Outcome != "changed" {
			t.Errorf("Run(long rules, the length cap on) = %+v; want it parsed", got)
		}
		if !capped && got.Reason != "regex_cap_exceeded" {
			t.Errorf("Run(long rules, the length cap off) = %+v; want it refused at the ceiling", got)
		}
	}
}

// The length cap is part of a deny feed's parse: a change of it parses an unchanged download again, never keeping the
// verdict of the other setting. Off, then on, then off again: refused, parsed, refused.
func TestAChangeOfTheLengthCapParsesTheDownloadAgain(t *testing.T) {
	stage, _, source := localStage(t)
	feed := testFeed("dnsbl", "enabled", "auto", "file://"+source)
	writeFile(t, source, longRules(t))
	if got := runs(stage, feed, "none"); got.Reason != "regex_cap_exceeded" {
		t.Fatalf("Run(the length cap off) = %+v; want it refused at the ceiling", got)
	}
	stage.RegexCap = true
	if got := runs(stage, feed, "none"); got.Outcome != "changed" {
		t.Errorf("Run(the same download, the length cap now on) = %+v; want it parsed", got)
	}
	stage.RegexCap = false
	if got := runs(stage, feed, "none"); got.Reason != "regex_cap_exceeded" {
		t.Errorf("Run(the same download, the length cap off again) = %+v; want it refused, not kept as unchanged", got)
	}
}

// A Custom List's expressions are served on Permit too (issue #6787), so there a change of the length cap is a changed setting of it; for a
// download that only permits it is none.
func TestAChangeOfTheLengthCapIsASettingOfAPermitCustomList(t *testing.T) {
	for _, origin := range []feedset.Origin{feedset.Typed, feedset.Download} {
		stage, _, source := localStage(t)
		stage.ICANN = icannOf(t, "com")
		feed := testFeed("dnsbl", "enabled", "auto", "file://"+source)
		feed.Origin, feed.Text, feed.Denies = origin, "/^ads[0-9]/\n", false
		writeFile(t, source, "/^ads[0-9]/\n")
		if got := runs(stage, feed, "none"); got.Outcome != "changed" {
			t.Fatalf("%v: %+v", origin, got)
		}
		stage.RegexCap = true
		if got := stage.SettingsChanged(&feed); got != (origin == feedset.Typed) {
			t.Errorf("%v: changed %t", origin, got)
		}
	}
}

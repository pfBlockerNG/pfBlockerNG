package feedrun

import (
	"fmt"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
	"strings"
	"testing"
)

// regexRules is an Adblock list of n regex rules that no domain can stand for.
func regexRules(n int) string {
	var b strings.Builder
	b.WriteString("[Adblock Plus 2.0]\n")
	for i := range n {
		fmt.Fprintf(&b, "/^r[0-9]x%d\\.example$/\n", i)
	}
	return b.String()
}

// A downloaded permit feed's rows are allows, and the decider compiles none of its regex rules: they do not count toward the cap, so a
// permit feed of 10,001 is parsed, while a deny feed of the same download is refused.
func TestAPermitFeedIsNotHeldToTheRegexCap(t *testing.T) {
	for _, permit := range []bool{true, false} {
		stage, _, source := localStage(t)
		feed := testFeed("dnsbl", "enabled", "auto", "file://"+source)
		feed.Denies = !permit
		writeFile(t, source, regexRules(10_001))
		got := runs(stage, feed, "none")
		if permit && got.Outcome != "changed" {
			t.Errorf("Run(a permit feed of 10,001 regex rules) = %+v; want it parsed", got)
		}
		if !permit && got.Reason != "regex_cap_exceeded" {
			t.Errorf("Run(a deny feed of 10,001 regex rules) = %+v; want it refused at the cap", got)
		}
	}
}

// A Custom_List over the cap is refused as the list the admin wrote, not a download: its reason names the custom list.
func TestACustomListOverTheRegexCapIsRefusedAsTheList(t *testing.T) {
	stage, _, source := localStage(t)
	feed := testFeed("dnsbl", "enabled", "auto", "file://"+source)
	feed.Origin, feed.Text, feed.Source = feedset.Typed, regexRules(10_001), ""
	got := runs(stage, feed, "none")
	if got.Reason != "regex_cap_exceeded" || !strings.Contains(got.Detail, "the Custom List holds 10001 regex rules") ||
		strings.Contains(got.Detail, "download") {
		t.Errorf("Run(a custom list of 10,001 regex rules) = %+v; want it refused, the reason naming the custom list", got)
	}
}

// A Custom List's regex rules work on Permit too (issue #6787), so the list is held to the cap there as on Deny.
func TestACustomListOnPermitIsHeldToTheRegexCap(t *testing.T) {
	for n, reason := range map[int]string{10_001: "regex_cap_exceeded", 2: ""} {
		stage, _, _ := localStage(t)
		feed := testFeed("dnsbl", "enabled", "auto", "")
		feed.Origin, feed.Text, feed.Denies = feedset.Typed, regexRules(n), false
		if got := runs(stage, feed, "none"); got.Reason != reason {
			t.Errorf("Run(a custom list on Permit of %d regex rules) = %+v; want the reason %q", n, got, reason)
		}
	}
}

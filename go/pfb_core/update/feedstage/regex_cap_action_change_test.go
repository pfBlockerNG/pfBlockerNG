package feedstage

import "testing"

// A permit feed is not held to the regex caps, so a change of its action to deny must parse its download again: an
// unchanged download of 10,001 regex rules, accepted while the feed permits, is refused at the cap once it denies, never
// kept as unchanged and served whole.
func TestAPermitFeedTurnedToDenyIsHeldToTheRegexCap(t *testing.T) {
	stage, _, source := localStage(t)
	feed := testFeed("dnsbl", "enabled", "auto", "file://"+source)
	writeFile(t, source, regexRules(10_001))
	feed.Permit = true
	if got := run(stage, feed, "none"); got.Disposition != "changed" {
		t.Fatalf("Run(a permit feed of 10,001 regex rules) = %+v; want it parsed", got)
	}
	feed.Permit = false
	if got := run(stage, feed, "none"); got.Reason != "regex_cap_exceeded" {
		t.Errorf("Run(the same download, the feed now deny) = %+v; want it refused at the cap", got)
	}
}

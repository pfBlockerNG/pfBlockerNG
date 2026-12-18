package feedstage

import (
	"strings"
	"testing"
)

// Scenario: a list whose only entry holds a NUL, behind a long comment header, run through a pre-script. The NUL line is
// dropped at normalization and the script's output holds comments only, so the run has no entry to publish: it must keep
// the published list, as the same input without a pre-script does, never replace it with the empty placeholder.
// Given a published list, when the source becomes 1.1 MiB of comment lines and then one entry holding a NUL, then the
// run ends empty and the published list stays.
func TestAListLeftWithCommentsAfterNULDropsAndAPreScriptKeepsItsPublishedList(t *testing.T) {
	stage, feed, source := localStage(t)
	writePreScript(t, stage, &feed, "exit 0\n")
	writeFile(t, source, "198.51.100.1\n")
	if r := run(stage, feed, "none"); r.Disposition != "changed" {
		t.Fatalf("the baseline run = %+v", r)
	}
	list := stage.Paths.FeedDir + "/feed_v4.parsed.ip"
	if before := readFile(t, list); before != "198.51.100.1\n" {
		t.Fatalf("the baseline list = %q", before)
	}
	writeFile(t, source, strings.Repeat("# comment line of the header, long enough to pass a MIME probe\n", 18000)+"198.51.100.2\x00\n")
	got := run(stage, feed, "none")
	if got.Placeholder != "" || got.Disposition == "changed" {
		t.Errorf("Run = %+v, want an empty run with no placeholder", got)
	}
	if after := readFile(t, list); after != "198.51.100.1\n" {
		t.Errorf("the published list = %q, want %q to stay", after, "198.51.100.1\n")
	}
}

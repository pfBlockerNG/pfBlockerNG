package feedstage

import (
	"context"
	"path/filepath"
	"testing"
)

// PR #4481 review L4 (issue #4473): a custom Domain/AS list's failure marker clears only when the exclusive no-prefix
// outcome publishes its list. A run that resolved only ASes with no prefix of the family but published nothing keeps it.

// Scenario: a custom list with a live marker resolves only an AS with no prefix, and its pre-script fails.
// Given a custom IPv4 Domain/AS list of AS64500 whose list holds its IPv4 range and whose failure marker stands, when
// asn.mmdb later lists only an IPv6 row for the AS and the list's pre-script exits 1, then the run fails at the script,
// the last list stays, and so does the marker: the outcome that would retire it was never published.
func TestACustomListsMarkerStaysWhenItsNoPrefixOutcomeIsNotPublished(t *testing.T) {
	stage, feed, _, list := noPrefixScriptStage(t)
	marker := filepath.Join(stage.Paths.FeedDir, "feed_v4.fail")
	writeFile(t, marker, "")
	writePreScript(t, stage, &feed, "exit 1\n")
	got := stage.Run(context.Background(), feed, Change{Force: "none"})
	if got.Disposition != "failed" || got.Reason != "script_failed" {
		t.Fatalf("the run = %+v, want failed with script_failed", got)
	}
	if after := readFile(t, list); after != "198.51.100.0/24\n" {
		t.Errorf("the list = %q, want the last list kept", after)
	}
	if !regularExists(marker) {
		t.Error("the custom list's marker is gone, want it kept: its no-prefix outcome was not published")
	}
}

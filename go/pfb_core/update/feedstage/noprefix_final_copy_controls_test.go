package feedstage

import (
	"context"
	"testing"
)

// PR #4481 review CR-b/CR-c (issue #4473), controls: a copy the list scripts left that reads whole and holds no content
// still publishes the exclusive no-prefix outcome's list empty; a copy with content keeps the last list.

// Given a custom IPv4 Domain/AS list of AS64500 whose list holds its IPv4 range, when asn.mmdb later lists only an IPv6 row
// for the AS and the list scripts run as each case names, then the list is published empty or the last list stays.
func TestTheExclusiveNoPrefixOutcomeReadsEveryCopyTheListScriptsLeave(t *testing.T) {
	const kept = "198.51.100.0/24\n"
	for _, tc := range []struct {
		name, pre, post, disposition, list string
	}{
		{"a post-script leaves a readable copy of zero bytes", "", ": > \"$1\"\n", "changed", ""},
		{"a pre-script leaves a comment and the post-script leaves its copy", "printf '# nothing left\\n' > \"$1\"\n",
			"exit 0\n", "changed", ""},
		{"both scripts leave zero bytes", ": > \"$1\"\n", ": > \"$1\"\n", "changed", ""},
		{"a pre-script leaves a comment and the post-script an address", "printf '# nothing left\\n' > \"$1\"\n",
			"printf '203.0.113.9\\n' > \"$1\"\n", "empty", kept},
		{"a pre-script leaves a line that is no address and the post-script leaves its copy", "printf 'no address\\n' > \"$1\"\n",
			"exit 0\n", "empty", kept},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stage, feed, _, list := noPrefixScriptStage(t)
			if tc.pre != "" {
				writePreScript(t, stage, &feed, tc.pre)
			}
			writePostScript(t, stage, &feed, tc.post)
			got := stage.Run(context.Background(), feed, Change{Force: "none"})
			if got.Disposition != tc.disposition || got.Reason != "" || got.PostScriptFailed {
				t.Fatalf("the run = %+v, want %s with no failure", got, tc.disposition)
			}
			if after := readFile(t, list); after != tc.list {
				t.Errorf("the list = %q, want %q", after, tc.list)
			}
		})
	}
}

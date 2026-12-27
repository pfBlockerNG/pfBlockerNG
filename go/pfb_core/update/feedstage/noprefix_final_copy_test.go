package feedstage

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// PR #4481 review CR-b/CR-c (issue #4473): the exclusive no-prefix outcome publishes the list empty only when the copy the
// list scripts left reads whole and holds no content. A copy the post-script deleted, or one that cannot be read, keeps
// the last list, whatever the pre-script left.

// writePostScript installs the list script ip_post_test.sh in the stage's script folder and names it the feed's post-script.
func writePostScript(t *testing.T, stage *Stage, feed *Feed, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(stage.Paths.ScriptDirs[0], "ip_post_test.sh"), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	feed.PostScript = "ip_post_test.sh"
}

// Scenario: a pre-script leaves only a comment and the post-script removes its copy.
// Given a custom IPv4 Domain/AS list of AS64500 whose list holds its IPv4 range, when asn.mmdb later lists only an IPv6 row
// for the AS, the pre-script writes only a comment and the post-script removes its copy and exits 0, then the run is empty
// and the last list stays, as it does when the post-script alone removes its copy.
func TestAnOnlyNoPrefixBatchWhosePostScriptRemovesItsCopyAfterAPreScriptKeepsTheLastList(t *testing.T) {
	stage, feed, _, list := noPrefixScriptStage(t)
	writePreScript(t, stage, &feed, "printf '# nothing left\\n' > \"$1\"\n")
	writePostScript(t, stage, &feed, "rm -f \"$1\"\n")
	got := stage.Run(context.Background(), feed, Change{Force: "none"})
	if got.Disposition != "empty" || got.PostScriptFailed || got.Placeholder != "" {
		t.Fatalf("the run = %+v, want empty, no placeholder, the post-script succeeded", got)
	}
	if after := readFile(t, list); after != "198.51.100.0/24\n" {
		t.Errorf("the list = %q, want the last list kept", after)
	}
}

// Scenario: the post-script leaves a copy of zero bytes that cannot be read.
// Given that list, when the post-script empties its copy to zero bytes, makes it unreadable and exits 0, then the copy
// could not be read, which is no readable empty copy: the run is empty and the last list stays.
func TestAnOnlyNoPrefixBatchWhoseZeroByteCopyCannotBeReadKeepsTheLastList(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens a file of mode 000, so the copy cannot be made unreadable")
	}
	stage, feed, _, list := noPrefixScriptStage(t)
	writePostScript(t, stage, &feed, ": > \"$1\"; chmod 000 \"$1\"\n")
	got := stage.Run(context.Background(), feed, Change{Force: "none"})
	if got.Disposition != "empty" || got.PostScriptFailed || got.Placeholder != "" {
		t.Fatalf("the run = %+v, want empty, no placeholder, the post-script succeeded", got)
	}
	if after := readFile(t, list); after != "198.51.100.0/24\n" {
		t.Errorf("the list = %q, want the last list kept", after)
	}
}

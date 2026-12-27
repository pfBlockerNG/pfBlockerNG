package feedrun

import (
	"os"
	"path/filepath"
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
	if err := os.WriteFile(filepath.Join(stage.ScriptDirs[0], "ip_pre_test.sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	feed.PreScript = "ip_pre_test.sh"
	writeFile(t, source, "198.51.100.1\n")
	if r := runs(stage, feed, "none"); r.Outcome != "changed" {
		t.Fatalf("the baseline run = %+v", r)
	}
	list := stage.Dirs["ipv4"] + "/feed_v4.parsed.ip"
	if before := readFile(t, list); before != "198.51.100.1\n" {
		t.Fatalf("the baseline list = %q", before)
	}
	writeFile(t, source, strings.Repeat("# comment line of the header, long enough to pass a MIME probe\n", 18000)+"198.51.100.2\x00\n")
	got := runs(stage, feed, "none")
	if got.Outcome != "empty" {
		t.Errorf("Run = %+v, want an empty run", got)
	}
	if after := readFile(t, list); after != "198.51.100.1\n" {
		t.Errorf("the published list = %q, want %q to stay", after, "198.51.100.1\n")
	}
}

package feedstage

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// PR #4481 review L1 and N1 controls (issue #4473): each outcome of the no_prefixes line is pinned word for word, and a
// run whose COMMIT stands, which Recover finishes, says nothing of the AS is in the list.

// Scenario: the only AS has no prefix of the family, and an operation of the run's written COMMIT fails.
// Given that list, when renaming the run's new list into place fails after COMMIT stands, then the run fails at publish
// as baseline_commit_failed, Recover finishes it so the list holds nothing of the AS, and the update log says nothing of
// it is in the list.
func TestAnOnlyNoPrefixBatchWhoseCommitStandsSaysNothingOfItIsInTheList(t *testing.T) {
	stage, feed, log, list := noPrefixScriptStage(t)
	withFault(t, func(op, path string) error {
		if op == "rename" && filepath.Base(path) == "feed_v4.parsed.ip" &&
			strings.HasPrefix(filepath.Base(filepath.Dir(path)), ".pfbrun-") {
			return syscall.EIO
		}
		return nil
	})
	got := stage.Run(context.Background(), feed, Change{Force: "none"})
	fault = noFault
	if got.Disposition != "failed" || got.Stage != "publish" || got.Reason != "baseline_commit_failed" {
		t.Fatalf("the run = %+v, want failed at publish with baseline_commit_failed", got)
	}
	if err := Recover(stage.Paths.FeedDir); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if after := readFile(t, list); after != "" {
		t.Fatalf("after Recover the list = %q, want it empty", after)
	}
	line := "feed ipv4:feed_v4: no_prefixes: AS64500 has no IPv4 prefix; nothing of it is in the list\n"
	if !strings.Contains(log.String(), line) {
		t.Errorf("the update log lacks %q; log:\n%s", line, log.String())
	}
}

// Scenario: the publish of the run fails, the pre-script fails, or the post-script leaves no address: each is named.
// Given an only no-prefix list with its last list, when the run ends each way, then the update log's no_prefixes line
// names that outcome word for word.
func TestTheNoPrefixesLineNamesWhyTheLastListStays(t *testing.T) {
	for _, tc := range []struct {
		name, outcome string
		setup         func(t *testing.T, stage *Stage, feed *Feed)
	}{
		{"publish fails", "the last list stays, as its publish failed", func(t *testing.T, _ *Stage, _ *Feed) {
			withFault(t, func(op, path string) error {
				if op == "sync" && filepath.Base(path) == "COMMIT.tmp" {
					return syscall.EIO
				}
				return nil
			})
		}},
		{"pre-script fails", "the last list stays, as the pre-script failed", func(t *testing.T, stage *Stage, feed *Feed) {
			writePreScript(t, stage, feed, "exit 1\n")
		}},
		{"post-script leaves no address", "the last list stays, as the run left no address in it",
			func(t *testing.T, stage *Stage, feed *Feed) {
				post := filepath.Join(stage.Paths.ScriptDirs[0], "ip_post_test.sh")
				if err := os.WriteFile(post, []byte("#!/bin/sh\nrm -f \"$1\"\n"), 0o755); err != nil {
					t.Fatal(err)
				}
				feed.PostScript = "ip_post_test.sh"
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stage, feed, log, _ := noPrefixScriptStage(t)
			tc.setup(t, stage, &feed)
			stage.Run(context.Background(), feed, Change{Force: "none"})
			fault = noFault
			line := "feed ipv4:feed_v4: no_prefixes: AS64500 has no IPv4 prefix; " + tc.outcome + "\n"
			if !strings.Contains(log.String(), line) {
				t.Errorf("the update log lacks %q; log:\n%s", line, log.String())
			}
		})
	}
}

package feedstage

import (
	"context"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// PR #4481 review L1 (issue #4473): the no_prefixes line is written once the run's publish is known. A run whose publish
// fails keeps the last list, so its update log must not say that nothing of the AS is in the list.

// Scenario: the only AS has no prefix of the family, and the run's publish fails.
// Given that list, when syncing the run's COMMIT.tmp fails, then the run fails at publish as parsed_publish_failed and the
// last list stays, and the update log says the AS has no IPv4 prefix and that the last list stays, as its publish failed,
// never that nothing of it is in the list.
func TestAnOnlyNoPrefixBatchWhosePublishFailsSaysTheLastListStays(t *testing.T) {
	stage, feed, log, list := noPrefixScriptStage(t)
	withFault(t, func(op, path string) error {
		if op == "sync" && filepath.Base(path) == "COMMIT.tmp" {
			return syscall.EIO
		}
		return nil
	})
	got := stage.Run(context.Background(), feed, Change{Force: "none"})
	fault = noFault
	if got.Disposition != "failed" || got.Stage != "publish" || got.Reason != "parsed_publish_failed" {
		t.Fatalf("the run = %+v, want failed at publish with parsed_publish_failed", got)
	}
	if after := readFile(t, list); after != "198.51.100.0/24\n" {
		t.Fatalf("the list = %q, want the last list kept", after)
	}
	prefix := "feed ipv4:feed_v4: no_prefixes: AS64500 has no IPv4 prefix; the last list stays"
	if !strings.Contains(log.String(), prefix) {
		t.Errorf("the update log lacks %q; log:\n%s", prefix, log.String())
	}
	if strings.Contains(log.String(), "nothing of it is in the list") {
		t.Errorf("the update log says nothing of the AS is in the list, which kept its last list; log:\n%s", log.String())
	}
}

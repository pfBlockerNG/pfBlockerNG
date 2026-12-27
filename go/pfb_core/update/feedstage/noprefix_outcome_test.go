package feedstage

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
)

// PR #4481 review B1 (issue #4473): the update log's no_prefixes line states the run's real outcome. A run whose list
// scripts keep the last list must not say that nothing of the AS is in the list.

// noPrefixScriptStage is a custom IPv4 Domain/AS list of AS64500 whose list holds its IPv4 range, after which asn.mmdb lists
// only an IPv6 row for the AS, so the next whois resolves only an AS with no IPv4 prefix.
func noPrefixScriptStage(t *testing.T) (*Stage, Feed, *bytes.Buffer, string) {
	t.Helper()
	stage, feed, _ := localStage(t)
	stage.Fetcher.ASNDB = filepath.Join(t.TempDir(), "asn.mmdb")
	geoiptest.WriteASN(t, stage.Fetcher.ASNDB, "198.51.100.0,198.51.100.255,AS64500,Example,example.net\n")
	feed.Custom, feed.WhoisConvert, feed.CustomText, feed.Source = true, true, "AS64500\n", ""
	list := filepath.Join(stage.Paths.FeedDir, "feed_v4.parsed.ip")
	if got := stage.Run(context.Background(), feed, Change{Force: "none"}); got.Disposition != "changed" {
		t.Fatalf("the run while the AS holds an IPv4 range = %+v, want changed", got)
	}
	if before := readFile(t, list); before != "198.51.100.0/24\n" {
		t.Fatalf("the list = %q, want the AS's range", before)
	}
	geoiptest.WriteASN(t, stage.Fetcher.ASNDB, "2001:db8::,2001:db8::ffff,AS64500,Example,example.net\n")
	var log bytes.Buffer
	stage.Log = &log
	return stage, feed, &log, list
}

// Scenario: the only AS has no prefix of the family, and a post-script that removes its copy keeps the last list.
// Given that list, when its post-script removes its copy and exits 0, then the run is empty and the last list stays, and
// the update log says the AS has no IPv4 prefix and that the last list stays, never that nothing of it is in the list.
func TestAnOnlyNoPrefixBatchWhosePostScriptKeepsTheLastListSaysSo(t *testing.T) {
	stage, feed, log, list := noPrefixScriptStage(t)
	if err := os.WriteFile(filepath.Join(stage.Paths.ScriptDirs[0], "ip_post_test.sh"), []byte("#!/bin/sh\nrm -f \"$1\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	feed.PostScript = "ip_post_test.sh"
	got := stage.Run(context.Background(), feed, Change{Force: "none"})
	if got.Disposition != "empty" || got.PostScriptFailed {
		t.Fatalf("the run = %+v, want empty with the post-script succeeded", got)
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

// Scenario: the only AS has no prefix of the family, and a pre-script that fails.
// Given that list, when its pre-script exits 1, then the run fails as script_failed and the last list stays, and the
// update log says the AS has no IPv4 prefix and that the last list stays, never that nothing of it is in the list.
func TestAnOnlyNoPrefixBatchWhosePreScriptFailsSaysTheLastListStays(t *testing.T) {
	stage, feed, log, list := noPrefixScriptStage(t)
	writePreScript(t, stage, &feed, "exit 1\n")
	got := stage.Run(context.Background(), feed, Change{Force: "none"})
	if got.Disposition != "failed" || got.Reason != "script_failed" {
		t.Fatalf("the run = %+v, want script_failed", got)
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

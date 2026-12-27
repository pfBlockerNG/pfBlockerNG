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

// PR #4481 review (issue #4473): only a batch whose every resolved entry is an AS with no prefix of the family publishes
// its list empty; a batch that also resolved prefixes, or failed, keeps today's rules.

// writePreScript installs the list script ip_pre_test.sh in the stage's script folder and names it the feed's pre-script.
func writePreScript(t *testing.T, stage *Stage, feed *Feed, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(stage.Paths.ScriptDirs[0], "ip_pre_test.sh"), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	feed.PreScript = "ip_pre_test.sh"
}

// Scenario: a populated AS beside an AS with no prefix of the family, and a pre-script that leaves a comment only.
// Given a custom IPv4 Domain/AS list of AS64500 (an IPv4 range) and AS64501 (IPv6 rows only), whose list holds the
// range, when its pre-script leaves only a comment, then the batch did not resolve only ASes with no prefix: the run is
// empty, as for any custom list whose script leaves no content, and the last list stays.
func TestAPopulatedBatchWhoseScriptLeavesNoContentKeepsItsLastList(t *testing.T) {
	stage, feed, _ := localStage(t)
	stage.Fetcher.ASNDB = filepath.Join(t.TempDir(), "asn.mmdb")
	geoiptest.WriteASN(t, stage.Fetcher.ASNDB, "198.51.100.0,198.51.100.255,AS64500,V4Net,v4.example\n"+
		"2001:db8::,2001:db8::ffff,AS64501,V6Only,v6.example\n")
	feed.Custom, feed.WhoisConvert, feed.CustomText, feed.Source = true, true, "AS64500\nAS64501\n", ""
	list := filepath.Join(stage.Paths.FeedDir, "feed_v4.parsed.ip")
	if got := stage.Run(context.Background(), feed, Change{Force: "none"}); got.Disposition != "changed" {
		t.Fatalf("the run without a script = %+v, want changed", got)
	}
	if before := readFile(t, list); before != "198.51.100.0/24\n" {
		t.Fatalf("the list = %q, want the populated AS's range", before)
	}
	writePreScript(t, stage, &feed, "printf '# nothing left\\n' > \"$1\"\n")
	if got := stage.Run(context.Background(), feed, Change{Force: "none"}); got.Disposition != "empty" || got.Reason != "" {
		t.Fatalf("the run whose script leaves a comment only = %+v, want empty", got)
	}
	if after := readFile(t, list); after != "198.51.100.0/24\n" {
		t.Errorf("the list = %q, want the last list kept", after)
	}
}

// Scenario: the only AS has no prefix of the family, and a pre-script that succeeds and writes nothing.
// Given a custom IPv4 Domain/AS list of AS64500, whose list holds its IPv4 range, when asn.mmdb later lists only an IPv6
// row for the AS and the list's pre-script empties its copy to zero bytes and exits 0, then the batch resolved only an AS
// with no IPv4 prefix and the script added nothing: the run publishes the list empty, not the stale range.
func TestAnOnlyNoPrefixBatchWhoseScriptWritesNothingPublishesItsListEmpty(t *testing.T) {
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
	writePreScript(t, stage, &feed, ": > \"$1\"\n")
	got := stage.Run(context.Background(), feed, Change{Force: "none"})
	if got.Disposition != "changed" || got.Reason != "" {
		t.Fatalf("the run = %+v, want changed and no failure reason", got)
	}
	if after := readFile(t, list); after != "" {
		t.Errorf("the list = %q, want it published empty, not the stale range", after)
	}
}

// Scenario: a custom Domain/AS list recovers from a failed run to an AS with no prefix of the family.
// Given a custom IPv4 Domain/AS list of AS64500 that asn.mmdb did not list, so its run failed and left the live marker,
// when asn.mmdb later lists only an IPv6 row for the AS and the list runs again, then the run succeeds and publishes the
// list empty, and the marker of the failure it recovered from is gone with it.
func TestACustomListRecoveringToAnASWithNoPrefixClearsItsMarker(t *testing.T) {
	stage, feed, _ := localStage(t)
	stage.Fetcher.ASNDB = filepath.Join(t.TempDir(), "asn.mmdb")
	geoiptest.WriteASN(t, stage.Fetcher.ASNDB, "203.0.113.0,203.0.113.255,AS64599,Other,other.example\n")
	feed.Custom, feed.WhoisConvert, feed.CustomText, feed.Source = true, true, "AS64500\n", ""
	marker := filepath.Join(stage.Paths.FeedDir, "feed_v4.fail")
	if got := stage.Run(context.Background(), feed, Change{Force: "none"}); got.Reason != "whois_failed" {
		t.Fatalf("the run of an AS asn.mmdb does not list = %+v, want whois_failed", got)
	}
	if !regularExists(marker) {
		t.Fatal("no live marker after the failed run")
	}
	geoiptest.WriteASN(t, stage.Fetcher.ASNDB, "2001:db8::,2001:db8::ffff,AS64500,Example,example.net\n")
	got := stage.Run(context.Background(), feed, Change{Force: "none"})
	if got.Disposition != "changed" || got.Reason != "" {
		t.Fatalf("the recovering run = %+v, want changed and no failure reason", got)
	}
	if after := readFile(t, filepath.Join(stage.Paths.FeedDir, "feed_v4.parsed.ip")); after != "" {
		t.Errorf("the list = %q, want it published empty", after)
	}
	if regularExists(marker) {
		t.Error("the marker of the failed run stands, want it cleared by the successful run")
	}
}

// Scenario: a plain custom list emptied to a blank line is switched to a Domain/AS list of an AS with no prefix.
// Given a custom IPv4 list whose address stays in its list after its text became a blank line (an emptied custom list
// keeps its last list), when the list is switched to Domain/AS resolution of AS64500, which asn.mmdb lists with IPv6 rows
// only, then the run is not reused for the same normalized newline: it publishes the list empty, not the stale address.
func TestAnEmptiedCustomListSwitchedToAnASWithNoPrefixIsNotReused(t *testing.T) {
	stage, feed, _ := localStage(t)
	stage.Fetcher.ASNDB = filepath.Join(t.TempDir(), "asn.mmdb")
	geoiptest.WriteASN(t, stage.Fetcher.ASNDB, "2001:db8::,2001:db8::ffff,AS64500,Example,example.net\n")
	feed.Custom, feed.CustomText, feed.Source = true, "198.51.100.1\n", ""
	list := filepath.Join(stage.Paths.FeedDir, "feed_v4.parsed.ip")
	if got := stage.Run(context.Background(), feed, Change{Force: "none"}); got.Disposition != "changed" {
		t.Fatalf("the run of the custom list = %+v, want changed", got)
	}
	feed.CustomText = "\n"
	if got := stage.Run(context.Background(), feed, Change{Force: "none"}); got.Disposition != "empty" {
		t.Fatalf("the run of the blank custom list = %+v, want empty", got)
	}
	if before := readFile(t, list); before != "198.51.100.1\n" {
		t.Fatalf("the list = %q, want the last address kept", before)
	}
	feed.WhoisConvert, feed.CustomText = true, "AS64500\n"
	got := stage.Run(context.Background(), feed, Change{Force: "none"})
	if got.Disposition != "changed" || got.Reason != "" {
		t.Fatalf("the run of the AS with no IPv4 prefix = %+v, want changed and no failure reason", got)
	}
	if after := readFile(t, list); after != "" {
		t.Errorf("the list = %q, want it published empty, not the stale address", after)
	}
}

// Scenario: a batch of an AS with no prefix of the family beside failures only.
// Given an IPv4 whois feed of AS64500, which asn.mmdb lists with IPv6 rows only, and a domain that never resolves, when it
// runs, then the batch fails and the last list stays, and the update log still says the AS has no IPv4 prefix, without
// claiming the list was replaced.
func TestAnASWithNoPrefixBesideFailuresIsStillReported(t *testing.T) {
	stage := testStage(t)
	var log bytes.Buffer
	stage.Log = &log
	stage.Fetcher.ASNDB = filepath.Join(t.TempDir(), "asn.mmdb")
	geoiptest.WriteASN(t, stage.Fetcher.ASNDB, "2001:db8::,2001:db8::ffff,AS64500,Example,example.net\n")
	got := run(stage, testFeed("ipv4", "enabled", "whois", "AS64500,AS64599"), "none")
	if got.Disposition != "failed" || got.Reason != "whois_failed" {
		t.Fatalf("the run = %+v, want whois_failed", got)
	}
	line := "feed ipv4:feed_v4: no_prefixes: AS64500 has no IPv4 prefix; the last list stays, as every other entry failed\n"
	if !strings.Contains(log.String(), line) {
		t.Errorf("the update log lacks %q; log:\n%s", line, log.String())
	}
	if strings.Contains(log.String(), "nothing of it is in the list") {
		t.Errorf("the update log claims the list was replaced; log:\n%s", log.String())
	}
}

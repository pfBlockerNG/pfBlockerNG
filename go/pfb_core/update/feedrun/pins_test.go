package feedrun

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
)

// A caller's cancellation while the IP post-script runs fails the feed as cancelled and publishes nothing.
func TestCancelDuringTheIPPostScriptIsReportedCancelled(t *testing.T) {
	ctx, script := cancelWhenScriptStarts(t)
	stage, feed, source := localStage(t)
	if err := os.WriteFile(filepath.Join(stage.ScriptDirs[0], "ip_post_blocks.sh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, source, "203.0.113.1\n")
	feed.PostScript = "ip_post_blocks.sh"
	got := stage.Run(ctx, &feed, Job{Ask: Anew})
	if cause := context.Cause(ctx); !errors.Is(cause, errScriptStarted) {
		t.Fatalf("the run = %+v ended with cause %v, want it cancelled once the script started", got, cause)
	}
	if got.Outcome != "failed" || got.Stage != "post-script" || got.Reason != "cancelled" {
		t.Fatalf("a run cancelled in its IP post-script = %+v, want failed/post-script/cancelled", got)
	}
	if _, err := os.Lstat(filepath.Join(stage.Dirs["ipv4"], "feed_v4.parsed.ip")); !os.IsNotExist(err) {
		t.Fatalf("a cancelled run left something at its list (%v), want nothing there", err)
	}
}

// Reuse needs the published list: a matching record without its list parses the download again.
func TestReuseNeedsThePublishedList(t *testing.T) {
	stage, feed, source := localStage(t)
	writeFile(t, source, "203.0.113.1\n")
	if got := runs(stage, feed, "none"); got.Outcome != "changed" {
		t.Fatalf("the first run = %+v", got)
	}
	list := filepath.Join(stage.Dirs["ipv4"], "feed_v4.parsed.ip")
	if err := os.Remove(list); err != nil {
		t.Fatal(err)
	}
	if got := runs(stage, feed, "none"); got.Outcome != "reparsed" {
		t.Fatalf("the run whose list is gone = %+v, want reparsed", got)
	}
	if got := readFile(t, list); got != "203.0.113.1\n" {
		t.Fatalf("the list = %q, want the download's entry", got)
	}
}

// A download that is no regular file is refused before the transfer, and what a link points at is never touched.
func TestDownloadThatIsNoRegularFileIsRefused(t *testing.T) {
	stage, feed, source := localStage(t)
	writeFile(t, source, "203.0.113.1\n")
	target := filepath.Join(t.TempDir(), "elsewhere")
	writeFile(t, target, "kept\n")
	orig := filepath.Join(stage.Dirs["ipv4"], "feed_v4.orig")
	if err := os.Symlink(target, orig); err != nil {
		t.Fatal(err)
	}
	got := stage.Run(context.Background(), &feed, Job{Ask: Check})
	if got.Outcome != "failed" || got.Stage != "fetch" || got.Reason != "baseline_unavailable" {
		t.Fatalf("a run over a linked download = %+v, want failed/fetch/baseline_unavailable", got)
	}
	if info, err := os.Lstat(orig); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the linked download is left %v (%v), want the link untouched", info, err)
	}
	if got := readFile(t, target); got != "kept\n" {
		t.Errorf("the link's target = %q, want it untouched", got)
	}
}

// Scenario (issue #4473): an ASN feed's AS stops holding prefixes of the feed's family.
// Given an IPv6 ASN feed whose AS had an IPv6 range, when asn.mmdb later lists only IPv4 rows for that AS and the feed runs
// again, then the run is no failure: it publishes the feed's list empty, as the AS holds no IPv6 prefix, and leaves no
// failure marker.
func TestAnASNFeedWithNoPrefixOfItsFamilyPublishesAnEmptyList(t *testing.T) {
	stage := testStage(t)
	db := filepath.Join(t.TempDir(), "asn.mmdb")
	geoiptest.WriteASN(t, db, "2001:db8::,2001:db8::ffff,AS64500,Example,example.net\n198.51.100.0,198.51.100.255,AS64500,Example,example.net\n")
	stage.Fetcher.ASNDB = db
	feed := testFeed("ipv6", "enabled", "auto", "")
	feed.Origin, feed.Ref = feedset.ASN, "AS64500"
	list := filepath.Join(stage.Dirs["ipv4"], "feed_v6.parsed.ip")
	if got := runs(stage, feed, "none"); got.Outcome != "changed" {
		t.Fatalf("the run while the AS holds an IPv6 range = %+v, want changed with one entry", got)
	}
	if before := readFile(t, list); before == "" {
		t.Fatal("the list is empty while the AS holds an IPv6 range")
	}
	geoiptest.WriteASN(t, db, "198.51.100.0,198.51.100.255,AS64500,Example,example.net\n")
	got := runs(stage, feed, "none")
	if got.Outcome != "changed" || got.Reason != "" {
		t.Fatalf("the run of an AS with no IPv6 prefix = %+v, want changed and no failure reason", got)
	}
	if after := readFile(t, list); after != "" {
		t.Errorf("the list = %q, want it published empty", after)
	}
	if regularExists(filepath.Join(stage.Dirs["ipv4"], "feed_v6.fail")) {
		t.Error("the failure marker stands, want none for an AS with no prefix of the family")
	}
}

package feedstage

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
)

// PR #4481 delta review (issue #4473), controls N1, N3 and N4 of the exclusive no-prefix outcome.

// Scenario (N1): a whois feed, not a custom list, whose only AS has no prefix of the family and whose pre-script writes
// nothing. Given an IPv4 whois feed of AS64500 whose list holds its IPv4 range, when asn.mmdb later lists only an IPv6 row
// for the AS and the feed's pre-script empties its copy to zero bytes and exits 0, then the run publishes the list empty.
func TestAnOnlyNoPrefixWhoisFeedWhoseScriptWritesNothingPublishesItsListEmpty(t *testing.T) {
	stage, _, _ := localStage(t)
	stage.Fetcher.ASNDB = filepath.Join(t.TempDir(), "asn.mmdb")
	geoiptest.WriteASN(t, stage.Fetcher.ASNDB, "198.51.100.0,198.51.100.255,AS64500,Example,example.net\n")
	feed := testFeed("ipv4", "enabled", "whois", "AS64500")
	list := filepath.Join(stage.Paths.FeedDir, "feed_v4.parsed.ip")
	if got := run(stage, feed, "none"); got.Disposition != "changed" {
		t.Fatalf("the run while the AS holds an IPv4 range = %+v, want changed", got)
	}
	if before := readFile(t, list); before != "198.51.100.0/24\n" {
		t.Fatalf("the list = %q, want the AS's range", before)
	}
	geoiptest.WriteASN(t, stage.Fetcher.ASNDB, "2001:db8::,2001:db8::ffff,AS64500,Example,example.net\n")
	writePreScript(t, stage, &feed, ": > \"$1\"\n")
	got := run(stage, feed, "none")
	if got.Disposition != "changed" || got.Reason != "" {
		t.Fatalf("the run = %+v, want changed and no failure reason", got)
	}
	if after := readFile(t, list); after != "" {
		t.Errorf("the list = %q, want it published empty, not the stale range", after)
	}
}

// Scenario (N3): a partial batch, an AS with no prefix of the family beside a populated AS and a failure.
// Given an IPv4 whois feed of AS64500 (IPv6 rows only), AS64501 (an IPv4 range) and AS64599 (not in asn.mmdb), when it
// runs, then the batch is partial (whois_partial) and its list holds the populated AS's range, and the update log says
// nothing of AS64500 is in it, never that the last list stays.
func TestAPartialBatchReportsTheASWithNoPrefixAsAbsentFromTheList(t *testing.T) {
	stage := testStage(t)
	var log bytes.Buffer
	stage.Log = &log
	stage.Fetcher.ASNDB = filepath.Join(t.TempDir(), "asn.mmdb")
	geoiptest.WriteASN(t, stage.Fetcher.ASNDB, "2001:db8::,2001:db8::ffff,AS64500,V6Only,v6.example\n"+
		"198.51.100.0,198.51.100.255,AS64501,V4Net,v4.example\n")
	got := run(stage, testFeed("ipv4", "enabled", "whois", "AS64500,AS64501,AS64599"), "none")
	if got.Reason != "whois_partial" {
		t.Fatalf("the run = %+v, want whois_partial", got)
	}
	if list := readFile(t, filepath.Join(stage.Paths.FeedDir, "feed_v4.parsed.ip")); list != "198.51.100.0/24\n" {
		t.Errorf("the list = %q, want the populated AS's range", list)
	}
	line := "feed ipv4:feed_v4: no_prefixes: AS64500 has no IPv4 prefix; nothing of it is in the list\n"
	if !strings.Contains(log.String(), line) {
		t.Errorf("the update log lacks %q; log:\n%s", line, log.String())
	}
	if strings.Contains(log.String(), "the last list stays") {
		t.Errorf("the update log says the last list stays for a batch that replaced it; log:\n%s", log.String())
	}
}

// Scenario (N4): a custom Domain/AS list with a live marker succeeds with a populated AS beside an AS with no prefix.
// Given a custom IPv4 Domain/AS list of AS64500 and AS64501 whose run failed for AS64500 (not in asn.mmdb) and left the
// live marker, when asn.mmdb later lists AS64500 with IPv6 rows only and the list runs again, then every entry resolved
// and the copy is AS64501's range as before (normalized_unchanged), but it is not the exclusive outcome: the custom
// list's marker stands, as for any populated success.
func TestACustomListsMarkerSurvivesAMixedNoPrefixSuccess(t *testing.T) {
	stage, feed, _ := localStage(t)
	stage.Fetcher.ASNDB = filepath.Join(t.TempDir(), "asn.mmdb")
	v4 := "198.51.100.0,198.51.100.255,AS64501,V4Net,v4.example\n"
	geoiptest.WriteASN(t, stage.Fetcher.ASNDB, v4)
	feed.Custom, feed.WhoisConvert, feed.CustomText, feed.Source = true, true, "AS64500\nAS64501\n", ""
	marker := filepath.Join(stage.Paths.FeedDir, "feed_v4.fail")
	stage.Run(context.Background(), feed, Change{Force: "none"})
	if !regularExists(marker) {
		t.Fatal("no live marker after the run with AS64500 missing from asn.mmdb")
	}
	geoiptest.WriteASN(t, stage.Fetcher.ASNDB, "2001:db8::,2001:db8::ffff,AS64500,V6Only,v6.example\n"+v4)
	got := stage.Run(context.Background(), feed, Change{Force: "none"})
	if got.Disposition != "unchanged" || got.Reason != "normalized_unchanged" {
		t.Fatalf("the mixed run = %+v, want unchanged with the same range", got)
	}
	if list := readFile(t, filepath.Join(stage.Paths.FeedDir, "feed_v4.parsed.ip")); list != "198.51.100.0/24\n" {
		t.Errorf("the list = %q, want the populated AS's range", list)
	}
	if !regularExists(marker) {
		t.Error("the custom list's marker is gone after a mixed success, want it kept as for any populated success")
	}
}

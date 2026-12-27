package feedstage

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
)

// A caller's cancellation while the IP post-script runs fails the feed as cancelled and publishes nothing.
func TestCancelDuringTheIPPostScriptIsReportedCancelled(t *testing.T) {
	ctx, script := cancelWhenScriptStarts(t)
	stage, feed, source := localStage(t)
	if err := os.WriteFile(filepath.Join(stage.Paths.ScriptDirs[0], "ip_post_blocks.sh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, source, "203.0.113.1\n")
	feed.PostScript = "ip_post_blocks.sh"
	got := stage.Run(ctx, feed, Change{Force: "download"})
	if cause := context.Cause(ctx); !errors.Is(cause, errScriptStarted) {
		t.Fatalf("the run = %+v ended with cause %v, want it cancelled once the script started", got, cause)
	}
	if got.Disposition != "failed" || got.Stage != "post-script" || got.Reason != "cancelled" {
		t.Fatalf("a run cancelled in its IP post-script = %+v, want failed/post-script/cancelled", got)
	}
	if _, err := os.Lstat(filepath.Join(stage.Paths.FeedDir, "feed_v4.parsed.ip")); !os.IsNotExist(err) {
		t.Fatalf("a cancelled run left something at its list (%v), want nothing there", err)
	}
}

// Reuse needs the published list: a matching record without its list parses the download again.
func TestReuseNeedsThePublishedList(t *testing.T) {
	stage, feed, source := localStage(t)
	writeFile(t, source, "203.0.113.1\n")
	if got := run(stage, feed, "none"); got.Disposition != "changed" {
		t.Fatalf("the first run = %+v", got)
	}
	list := filepath.Join(stage.Paths.FeedDir, "feed_v4.parsed.ip")
	if err := os.Remove(list); err != nil {
		t.Fatal(err)
	}
	if got := run(stage, feed, "none"); got.Disposition != "reparsed" {
		t.Fatalf("the run whose list is gone = %+v, want reparsed", got)
	}
	if got := readFile(t, list); got != "203.0.113.1\n" {
		t.Fatalf("the list = %q, want the download's entry", got)
	}
}

// Force both drops the digest of the last transfer, force download keeps it: a transfer answered 304 writes none.
func TestForceBothDropsTheTransferDigest(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotModified)
	}))
	defer server.Close()
	for force, kept := range map[string]bool{"download": true, "both": false} {
		stage := testStage(t)
		digest := filepath.Join(stage.Paths.FeedDir, "feed_v4.orig.xxhash128")
		writeFile(t, filepath.Join(stage.Paths.FeedDir, "feed_v4.orig"), "203.0.113.1\n")
		writeFile(t, digest, "0123456789abcdef0123456789abcdef")
		got := stage.Run(context.Background(), testFeed("ipv4", "enabled", "auto", server.URL+"/feed"), Change{Force: force})
		if got.Disposition != "reparsed" {
			t.Fatalf("force %s answered 304 = %+v, want reparsed", force, got)
		}
		if regularExists(digest) != kept {
			t.Errorf("force %s: the transfer digest kept = %v, want %v", force, regularExists(digest), kept)
		}
	}
}

// A whois feed of which nothing resolves fails and keeps its last download and list.
func TestWhoisWithNothingResolvedKeepsTheLastList(t *testing.T) {
	stage := testStage(t)
	resolve := true
	stage.Fetcher.Lookup = func(context.Context, string, string) ([]netip.Addr, error) {
		if resolve {
			return []netip.Addr{netip.MustParseAddr("203.0.113.19")}, nil
		}
		return nil, errors.New("lookup failed")
	}
	feed := testFeed("ipv4", "enabled", "whois", "one.example")
	if got := run(stage, feed, "none"); got.Disposition != "changed" {
		t.Fatalf("the first run = %+v", got)
	}
	orig, list := filepath.Join(stage.Paths.FeedDir, "feed_v4.orig"), filepath.Join(stage.Paths.FeedDir, "feed_v4.parsed.ip")
	before := map[string]string{orig: readFile(t, orig), list: readFile(t, list)}
	resolve = false
	if got := run(stage, feed, "none"); got.Disposition != "failed" || got.Stage != "whois" || got.Reason != "whois_failed" {
		t.Fatalf("the run of which nothing resolves = %+v, want failed/whois/whois_failed", got)
	}
	for path, want := range before {
		if got := readFile(t, path); got != want {
			t.Errorf("%s = %q after nothing resolved, want %q kept", filepath.Base(path), got, want)
		}
	}
}

// A download that is no regular file is refused before the transfer, and what a link points at is never touched.
func TestDownloadThatIsNoRegularFileIsRefused(t *testing.T) {
	stage, feed, source := localStage(t)
	writeFile(t, source, "203.0.113.1\n")
	target := filepath.Join(t.TempDir(), "elsewhere")
	writeFile(t, target, "kept\n")
	orig := filepath.Join(stage.Paths.FeedDir, "feed_v4.orig")
	if err := os.Symlink(target, orig); err != nil {
		t.Fatal(err)
	}
	got := stage.Run(context.Background(), feed, Change{Verdict: VerdictChanged, Force: "none"})
	if got.Disposition != "failed" || got.Stage != "fetch" || got.Reason != "baseline_unavailable" {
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
	feed := testFeed("ipv6", "enabled", "asn", "AS64500")
	list := filepath.Join(stage.Paths.FeedDir, "feed_v6.parsed.ip")
	if got := run(stage, feed, "none"); got.Disposition != "changed" || got.Entries != 1 {
		t.Fatalf("the run while the AS holds an IPv6 range = %+v, want changed with one entry", got)
	}
	if before := readFile(t, list); before == "" {
		t.Fatal("the list is empty while the AS holds an IPv6 range")
	}
	geoiptest.WriteASN(t, db, "198.51.100.0,198.51.100.255,AS64500,Example,example.net\n")
	got := run(stage, feed, "none")
	if got.Disposition != "changed" || got.Reason != "" {
		t.Fatalf("the run of an AS with no IPv6 prefix = %+v, want changed and no failure reason", got)
	}
	if after := readFile(t, list); after != "" {
		t.Errorf("the list = %q, want it published empty", after)
	}
	if regularExists(filepath.Join(stage.Paths.FeedDir, "feed_v6.fail")) {
		t.Error("the failure marker stands, want none for an AS with no prefix of the family")
	}
}

// Scenario (issue #4473): a row's AS with no prefix of the family sits beside an AS that has one.
// Given an IPv6 whois feed listing an AS with IPv4 rows only and an AS with an IPv6 range, when it runs, then the run is
// not whois_partial: it is changed and publishes the populated AS's prefix.
func TestAnASWithNoPrefixBesideAPopulatedOneIsNotAPartialWhois(t *testing.T) {
	stage := testStage(t)
	db := filepath.Join(t.TempDir(), "asn.mmdb")
	geoiptest.WriteASN(t, db, "198.51.100.0,198.51.100.255,AS64500,V4Only,v4only.net\n2001:db8:1::,2001:db8:1::ffff,AS64501,V6Net,v6.net\n")
	stage.Fetcher.ASNDB = db
	got := run(stage, testFeed("ipv6", "enabled", "whois", "AS64500,AS64501"), "none")
	if got.Disposition != "changed" || got.Reason != "" || got.Entries != 1 {
		t.Fatalf("the run = %+v, want changed with the populated AS's one entry, not whois_partial", got)
	}
	if list := readFile(t, filepath.Join(stage.Paths.FeedDir, "feed_v6.parsed.ip")); !strings.Contains(list, "2001:db8:1::") {
		t.Errorf("the list = %q, want the populated AS's prefix", list)
	}
}

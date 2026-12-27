package feedstage

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
)

// PR #4481 review L1 and L4 (issue #4473), controls: devel's placeholder rule still decides every result but the exclusive
// no-prefix outcome; a whois feed's exclusive outcome still publishes empty when its copies hold nothing; a custom list's
// marker clears when its exclusive outcome publishes, and a whois feed's marker as on devel.

// Given an IPv4 feed of an address, not a whois feed, whose list holds it, when its pre-script writes only a comment and
// its post-script writes an address to its copy, then devel's rule, which reads the pre-script's output, publishes the
// list empty as before.
func TestAFeedThatIsNotAnOnlyNoPrefixWhoisKeepsTheDevelPlaceholderRule(t *testing.T) {
	stage, feed, source := localStage(t)
	writeFile(t, source, "198.51.100.1\n")
	list := filepath.Join(stage.Paths.FeedDir, "feed_v4.parsed.ip")
	if got := run(stage, feed, "none"); got.Disposition != "changed" {
		t.Fatalf("the first run = %+v, want changed", got)
	}
	writePreScript(t, stage, &feed, "printf '# nothing left\\n' > \"$1\"\n")
	writePostScript(t, stage, &feed, "printf '203.0.113.9\\n' > \"$1\"\n")
	got := run(stage, feed, "parse")
	if got.Placeholder != "empty" {
		t.Fatalf("the run = %+v, want the list published empty by devel's rule", got)
	}
	if after := readFile(t, list); after != "" {
		t.Errorf("the list = %q, want it published empty", after)
	}
}

// Given an IPv4 whois feed of AS64500 whose list holds its IPv4 range, when asn.mmdb later lists only an IPv6 row for the AS,
// the pre-script writes only a comment and the post-script leaves its copy or empties it, then every copy holds nothing:
// the list is published empty.
func TestAnOnlyNoPrefixWhoisFeedWhoseCopiesHoldNothingPublishesItsListEmpty(t *testing.T) {
	for _, tc := range []struct{ name, post string }{
		{"the post-script leaves its copy", "exit 0\n"},
		{"the post-script empties its copy", ": > \"$1\"\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stage, _, _ := localStage(t)
			stage.Fetcher.ASNDB = filepath.Join(t.TempDir(), "asn.mmdb")
			geoiptest.WriteASN(t, stage.Fetcher.ASNDB, "198.51.100.0,198.51.100.255,AS64500,Example,example.net\n")
			feed := testFeed("ipv4", "enabled", "whois", "AS64500")
			list := filepath.Join(stage.Paths.FeedDir, "feed_v4.parsed.ip")
			if got := run(stage, feed, "none"); got.Disposition != "changed" {
				t.Fatalf("the run while the AS holds an IPv4 range = %+v, want changed", got)
			}
			geoiptest.WriteASN(t, stage.Fetcher.ASNDB, "2001:db8::,2001:db8::ffff,AS64500,Example,example.net\n")
			writePreScript(t, stage, &feed, "printf '# nothing left\\n' > \"$1\"\n")
			writePostScript(t, stage, &feed, tc.post)
			got := stage.Run(context.Background(), feed, Change{Force: "none"})
			if got.Disposition != "changed" || got.Placeholder != "empty" || got.Reason != "" {
				t.Fatalf("the run = %+v, want changed with the list published empty", got)
			}
			if after := readFile(t, list); after != "" {
				t.Errorf("the list = %q, want it published empty", after)
			}
		})
	}
}

// Given a custom IPv4 Domain/AS list of AS64500 whose list holds its IPv4 range and whose marker stands, when asn.mmdb later
// lists only an IPv6 row for the AS, then: the list published empty clears the marker; a post-script that removes its copy
// keeps the last list and the marker.
func TestACustomListsMarkerClearsOnlyWithItsPublishedNoPrefixList(t *testing.T) {
	for _, tc := range []struct {
		name, post, disposition string
		marker                  bool
	}{
		{"the list is published empty", "", "changed", false},
		{"the post-script removes its copy", "rm -f \"$1\"\n", "empty", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stage, feed, _, list := noPrefixScriptStage(t)
			marker := filepath.Join(stage.Paths.FeedDir, "feed_v4.fail")
			writeFile(t, marker, "")
			if tc.post != "" {
				writePostScript(t, stage, &feed, tc.post)
			}
			got := stage.Run(context.Background(), feed, Change{Force: "none"})
			if got.Disposition != tc.disposition || got.Reason != "" {
				t.Fatalf("the run = %+v, want %s with no failure", got, tc.disposition)
			}
			if regularExists(marker) != tc.marker {
				t.Errorf("marker present = %v, want %v", regularExists(marker), tc.marker)
			}
			if tc.marker && readFile(t, list) != "198.51.100.0/24\n" {
				t.Errorf("the list = %q, want the last list kept", readFile(t, list))
			}
		})
	}
}

// Given an IPv4 whois feed, not a custom list, of AS64500 whose list holds its IPv4 range and whose marker stands, when
// asn.mmdb later lists only an IPv6 row for the AS and its pre-script exits 1, then the run fails at the script and the
// marker is cleared, as on devel: a whois feed's resolved batch removes it whatever a later step does.
func TestAWhoisFeedsMarkerClearsAsOnDevelWhenItsPreScriptFails(t *testing.T) {
	stage, _, _ := localStage(t)
	stage.Fetcher.ASNDB = filepath.Join(t.TempDir(), "asn.mmdb")
	geoiptest.WriteASN(t, stage.Fetcher.ASNDB, "198.51.100.0,198.51.100.255,AS64500,Example,example.net\n")
	feed := testFeed("ipv4", "enabled", "whois", "AS64500")
	if got := run(stage, feed, "none"); got.Disposition != "changed" {
		t.Fatalf("the run while the AS holds an IPv4 range = %+v, want changed", got)
	}
	marker := filepath.Join(stage.Paths.FeedDir, "feed_v4.fail")
	writeFile(t, marker, "")
	geoiptest.WriteASN(t, stage.Fetcher.ASNDB, "2001:db8::,2001:db8::ffff,AS64500,Example,example.net\n")
	writePreScript(t, stage, &feed, "exit 1\n")
	got := stage.Run(context.Background(), feed, Change{Force: "none"})
	if got.Disposition != "failed" || got.Reason != "script_failed" {
		t.Fatalf("the run = %+v, want failed with script_failed", got)
	}
	if regularExists(marker) {
		t.Error("the whois feed's marker stands, want it cleared as on devel")
	}
}

// Given a custom IPv4 Domain/AS list of AS64500 whose list was published empty once asn.mmdb listed only an IPv6 row for the
// AS, when a marker is left again and the list runs once more with the same input, then the run reuses the normalized
// result (unchanged), which is the published exclusive outcome: the marker is cleared.
func TestACustomListsMarkerClearsWhenItsNoPrefixListIsReusedUnchanged(t *testing.T) {
	stage, feed, _, list := noPrefixScriptStage(t)
	if got := stage.Run(context.Background(), feed, Change{Force: "none"}); got.Disposition != "changed" {
		t.Fatalf("the run of the AS with no IPv4 prefix = %+v, want changed", got)
	}
	if after := readFile(t, list); after != "" {
		t.Fatalf("the list = %q, want it published empty", after)
	}
	marker := filepath.Join(stage.Paths.FeedDir, "feed_v4.fail")
	writeFile(t, marker, "")
	got := stage.Run(context.Background(), feed, Change{Force: "none"})
	if got.Disposition != "unchanged" || got.Reason != "normalized_unchanged" {
		t.Fatalf("the repeated run = %+v, want unchanged with normalized_unchanged", got)
	}
	if regularExists(marker) {
		t.Error("the custom list's marker stands after its no-prefix list was reused unchanged, want it cleared")
	}
	if after := readFile(t, list); after != "" {
		t.Errorf("the list = %q, want it still empty", after)
	}
}

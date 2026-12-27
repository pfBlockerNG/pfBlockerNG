package feedstage

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
)

// PR #4481 review L1 (issue #4473): a whois feed, not a custom list, publishes the exclusive no-prefix outcome's list
// empty only when every copy the list scripts leave reads whole and holds no content, as a custom list does. devel's
// placeholder rule, which reads the pre-script's output alone, still decides every other result.

// Scenario: a whois feed whose only AS has no prefix of the family, a pre-script that leaves a comment, and a post-script.
// Given an IPv4 whois feed of AS64500 whose list holds its IPv4 range, when asn.mmdb later lists only an IPv6 row for the
// AS, the pre-script writes only a comment and the post-script adds an address to its copy or removes the copy, then the
// copies the scripts left are not all empty: the run is empty, no placeholder is published, and the last list stays.
func TestAnOnlyNoPrefixWhoisFeedReadsThePostScriptsCopyBesideAPreScript(t *testing.T) {
	for _, tc := range []struct{ name, post string }{
		{"the post-script adds an address", "printf '203.0.113.9\\n' > \"$1\"\n"},
		{"the post-script removes its copy", "rm -f \"$1\"\n"},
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
			if before := readFile(t, list); before != "198.51.100.0/24\n" {
				t.Fatalf("the list = %q, want the AS's range", before)
			}
			geoiptest.WriteASN(t, stage.Fetcher.ASNDB, "2001:db8::,2001:db8::ffff,AS64500,Example,example.net\n")
			writePreScript(t, stage, &feed, "printf '# nothing left\\n' > \"$1\"\n")
			writePostScript(t, stage, &feed, tc.post)
			got := stage.Run(context.Background(), feed, Change{Force: "none"})
			if got.Disposition != "empty" || got.Placeholder != "" || got.PostScriptFailed {
				t.Fatalf("the run = %+v, want empty, no placeholder, the post-script succeeded", got)
			}
			if after := readFile(t, list); after != "198.51.100.0/24\n" {
				t.Errorf("the list = %q, want the last list kept", after)
			}
		})
	}
}

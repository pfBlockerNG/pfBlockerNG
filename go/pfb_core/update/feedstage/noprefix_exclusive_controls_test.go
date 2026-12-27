package feedstage

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
)

// PR #4481 review (issue #4473), controls of the exclusive no-prefix outcome.

// Scenario: the only AS has no prefix of the family, and a post-script that succeeds but leaves no copy to probe.
// Given a custom IPv4 Domain/AS list of AS64500, whose list holds its IPv4 range, when asn.mmdb later lists only an IPv6
// row for the AS and the list's post-script removes its copy and exits 0, then the empty-feed probe read nothing, which
// is no copy of zero bytes: the run is empty and the last list stays, as for any probe with nothing to read.
func TestAnOnlyNoPrefixBatchWhoseProbeReadsNothingKeepsItsLastList(t *testing.T) {
	stage, feed, _ := localStage(t)
	stage.Fetcher.ASNDB = filepath.Join(t.TempDir(), "asn.mmdb")
	geoiptest.WriteASN(t, stage.Fetcher.ASNDB, "198.51.100.0,198.51.100.255,AS64500,Example,example.net\n")
	feed.Custom, feed.WhoisConvert, feed.CustomText, feed.Source = true, true, "AS64500\n", ""
	list := filepath.Join(stage.Paths.FeedDir, "feed_v4.parsed.ip")
	if got := stage.Run(context.Background(), feed, Change{Force: "none"}); got.Disposition != "changed" {
		t.Fatalf("the run while the AS holds an IPv4 range = %+v, want changed", got)
	}
	geoiptest.WriteASN(t, stage.Fetcher.ASNDB, "2001:db8::,2001:db8::ffff,AS64500,Example,example.net\n")
	if err := os.WriteFile(filepath.Join(stage.Paths.ScriptDirs[0], "ip_post_test.sh"), []byte("#!/bin/sh\nrm -f \"$1\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	feed.PostScript = "ip_post_test.sh"
	got := stage.Run(context.Background(), feed, Change{Force: "none"})
	if got.Disposition != "empty" || got.PostScriptFailed {
		t.Fatalf("the run = %+v, want empty with the post-script succeeded", got)
	}
	if after := readFile(t, list); after != "198.51.100.0/24\n" {
		t.Errorf("the list = %q, want the last list kept", after)
	}
}

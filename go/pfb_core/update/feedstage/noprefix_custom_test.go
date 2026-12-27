package feedstage

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
)

// Scenario (issue #4473): a custom Domain/AS list's only AS stops holding prefixes of the feed's family.
// Given a custom IPv4 Domain/AS list "AS64500" whose AS had an IPv4 range, so its list holds that range, when asn.mmdb later
// lists only an IPv6 row for the AS and the feed runs again, then the run publishes the list empty, as the AS holds no
// IPv4 prefix: the stale range is not kept, nothing fails, no marker is left, and the update log says why.
func TestACustomListWhoseOnlyASHasNoPrefixPublishesItsListEmpty(t *testing.T) {
	stage, feed, _ := localStage(t)
	var log bytes.Buffer
	stage.Log = &log
	stage.Fetcher.ASNDB = filepath.Join(t.TempDir(), "asn.mmdb")
	geoiptest.WriteASN(t, stage.Fetcher.ASNDB, "198.51.100.0,198.51.100.255,AS64500,Example,example.net\n")
	feed.Custom, feed.WhoisConvert, feed.CustomText, feed.Source = true, true, "AS64500\n", ""
	list := filepath.Join(stage.Paths.FeedDir, "feed_v4.parsed.ip")
	if got := stage.Run(context.Background(), feed, Change{Force: "none"}); got.Disposition != "changed" {
		t.Fatalf("the run while the AS holds an IPv4 range = %+v, want changed", got)
	}
	if before := readFile(t, list); before != "198.51.100.0/24\n" {
		t.Fatalf("the list while the AS holds an IPv4 range = %q, want its range", before)
	}
	geoiptest.WriteASN(t, stage.Fetcher.ASNDB, "2001:db8::,2001:db8::ffff,AS64500,Example,example.net\n")
	got := stage.Run(context.Background(), feed, Change{Force: "none"})
	if got.Disposition != "changed" || got.Reason != "" {
		t.Fatalf("the run of an AS with no IPv4 prefix = %+v, want changed and no failure reason", got)
	}
	if after := readFile(t, list); after != "" {
		t.Errorf("the list = %q, want it published empty, not the stale range", after)
	}
	if regularExists(filepath.Join(stage.Paths.FeedDir, "feed_v4.fail")) {
		t.Error("the failure marker stands, want none for an AS with no prefix of the family")
	}
	line := "feed ipv4:feed_v4: no_prefixes: AS64500 has no IPv4 prefix; nothing of it is in the list\n"
	if !strings.Contains(log.String(), line) {
		t.Errorf("the update log lacks %q; log:\n%s", line, log.String())
	}
}

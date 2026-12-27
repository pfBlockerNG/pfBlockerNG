package feedstage

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
)

// PR #4481 review F6 (issue #4473): a custom list's mixed success still reports its AS with no prefix of the family.

// Scenario: the mixed run of TestACustomListsMarkerSurvivesAMixedNoPrefixSuccess, its update log read.
// Given a custom IPv4 Domain/AS list of AS64500 and AS64501 whose first run failed for AS64500 (not in asn.mmdb), when
// asn.mmdb later lists AS64500 with IPv6 rows only and the list runs again, then the run reuses AS64501's range and its
// update log names AS64500 as having no IPv4 prefix, none of which is in the list.
func TestACustomListsMixedNoPrefixSuccessReportsTheAS(t *testing.T) {
	stage, feed, _ := localStage(t)
	stage.Fetcher.ASNDB = filepath.Join(t.TempDir(), "asn.mmdb")
	v4 := "198.51.100.0,198.51.100.255,AS64501,V4Net,v4.example\n"
	geoiptest.WriteASN(t, stage.Fetcher.ASNDB, v4)
	feed.Custom, feed.WhoisConvert, feed.CustomText, feed.Source = true, true, "AS64500\nAS64501\n", ""
	stage.Run(context.Background(), feed, Change{Force: "none"})
	geoiptest.WriteASN(t, stage.Fetcher.ASNDB, "2001:db8::,2001:db8::ffff,AS64500,V6Only,v6.example\n"+v4)
	var log bytes.Buffer
	stage.Log = &log
	got := stage.Run(context.Background(), feed, Change{Force: "none"})
	if got.Disposition != "unchanged" || got.Reason != "normalized_unchanged" {
		t.Fatalf("the mixed run = %+v, want unchanged with the same range", got)
	}
	line := "feed ipv4:feed_v4: no_prefixes: AS64500 has no IPv4 prefix; nothing of it is in the list\n"
	if !strings.Contains(log.String(), line) {
		t.Errorf("the update log lacks %q; log:\n%s", line, log.String())
	}
}

package feedstage

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
)

// Issue #4473: a run whose AS has no prefix of the feed's family says so in the update log, as information, and the run
// is no failure; a run whose AS holds prefixes logs no such line.
func TestAnASWithNoPrefixIsReportedInTheUpdateLog(t *testing.T) {
	for _, tc := range []struct {
		name, source string
		logged       bool
	}{
		{"an AS with no IPv6 prefix", "AS64500", true},
		{"an AS with an IPv6 prefix", "AS64501", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stage := testStage(t)
			var log bytes.Buffer
			stage.Log = &log
			db := filepath.Join(t.TempDir(), "asn.mmdb")
			geoiptest.WriteASN(t, db, "198.51.100.0,198.51.100.255,AS64500,V4Only,v4only.net\n2001:db8:1::,2001:db8:1::ffff,AS64501,V6Net,v6.net\n")
			stage.Fetcher.ASNDB = db
			got := run(stage, testFeed("ipv6", "enabled", "asn", tc.source), "none")
			if got.Disposition != "changed" || got.Reason != "" {
				t.Fatalf("the run = %+v, want changed and no failure reason", got)
			}
			line := "feed ipv6:feed_v6: no_prefixes: AS64500 has no IPv6 prefix; nothing of it is in the list\n"
			if tc.logged && !strings.Contains(log.String(), line) {
				t.Errorf("the update log lacks %q; log:\n%s", line, log.String())
			}
			// a populated AS gets no no_prefixes record at all, whichever AS it would name
			if !tc.logged && strings.Contains(log.String(), "no_prefixes:") {
				t.Errorf("the update log holds a no_prefixes record for a populated AS; log:\n%s", log.String())
			}
		})
	}
}

// Scenario: a plain custom list (no Domain/AS resolution) is emptied.
// Given a custom list whose text held an address, so its list holds it, when the text is left with a comment only and the
// feed runs again, then the run is empty and the last list stays, as for any custom list with no content: only a whois that resolved
// ASes with no prefix of the family publishes a custom list empty.
func TestAnEmptiedPlainCustomListKeepsItsLastList(t *testing.T) {
	stage, feed, _ := localStage(t)
	feed.Custom, feed.CustomText, feed.Source = true, "198.51.100.1\n", ""
	list := filepath.Join(stage.Paths.FeedDir, "feed_v4.parsed.ip")
	if got := stage.Run(context.Background(), feed, Change{Force: "none"}); got.Disposition != "changed" {
		t.Fatalf("the run of the custom list = %+v, want changed", got)
	}
	if before := readFile(t, list); before != "198.51.100.1\n" {
		t.Fatalf("the list = %q, want the custom address", before)
	}
	feed.CustomText = "# emptied\n"
	if got := stage.Run(context.Background(), feed, Change{Force: "none"}); got.Disposition != "empty" || got.Reason != "" {
		t.Fatalf("the run of the emptied custom list = %+v, want empty", got)
	}
	if after := readFile(t, list); after != "198.51.100.1\n" {
		t.Errorf("the list = %q, want the last list kept", after)
	}
}

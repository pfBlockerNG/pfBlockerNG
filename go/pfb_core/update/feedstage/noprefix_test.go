package feedstage

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
)

// Issue #4473: a run whose AS has no prefix of the feed's family reports it as information: the notice no_prefixes and a
// line in the update log, never a failure; a run whose ASes all hold prefixes reports nothing.
func TestAnASWithNoPrefixIsReportedAsANotice(t *testing.T) {
	for _, tc := range []struct {
		name, source, notice string
	}{
		{"an AS with no IPv6 prefix", "AS64500", "no_prefixes"},
		{"an AS with an IPv6 prefix", "AS64501", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stage := testStage(t)
			var log bytes.Buffer
			stage.Log = &log
			csv := filepath.Join(t.TempDir(), "asn.csv")
			writeFile(t, csv, "198.51.100.0,198.51.100.255,AS64500,V4Only,v4only.net\n2001:db8:1::,2001:db8:1::ffff,AS64501,V6Net,v6.net\n")
			stage.Fetcher.ASNCSV = csv
			got := run(stage, testFeed("ipv6", "enabled", "asn", tc.source), "none")
			if got.Disposition != "changed" || got.Notice != tc.notice {
				t.Fatalf("the run = %+v, want changed with notice %q", got, tc.notice)
			}
			line := "feed ipv6:feed_v6: no_prefixes: AS64500 has no IPv6 prefix; nothing of it is in the list\n"
			if logged := strings.Contains(log.String(), line); logged != (tc.notice != "") {
				t.Errorf("the update log holds the notice line: %v, want %v; log:\n%s", logged, tc.notice != "", log.String())
			}
		})
	}
}

// Scenario: a custom Domain/AS list whose only AS has no prefix of the family.
// A custom list keeps whoisconvert()'s marker whatever the run does; an AS with no prefix is no failure, so it leaves none.
// The run is empty, not failed: a custom list that yields no entry keeps its last list, as feedparse rules for any custom
// list with no content.
func TestACustomListWithAnASOfNoPrefixLeavesNoMarker(t *testing.T) {
	stage, feed, _ := localStage(t)
	stage.Fetcher.ASNCSV = filepath.Join(t.TempDir(), "asn.csv")
	writeFile(t, stage.Fetcher.ASNCSV, "2001:db8::,2001:db8::ffff,AS64500,V6Only,v6only.net\n")
	feed.Custom, feed.WhoisConvert, feed.CustomText, feed.Source = true, true, "AS64500\n", ""
	got := stage.Run(context.Background(), feed, Change{Force: "none"})
	if got.Disposition != "empty" || got.Reason != "" || got.Notice != "no_prefixes" {
		t.Fatalf("the run = %+v, want empty, no failure reason, and the no_prefixes notice", got)
	}
	if regularExists(filepath.Join(stage.Paths.FeedDir, "feed_v4.fail")) {
		t.Error("the failure marker stands, want none for an AS with no prefix of the family")
	}
}

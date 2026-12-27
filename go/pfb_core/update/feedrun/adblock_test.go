package feedrun

import (
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
)

// Scenario: an Adblock feed is parsed as Adblock (issue #4272).
// Given an Adblock-headed DNSBL feed holding EasyPrivacy's path rule '.imgur.com/lumbar.gif', a bare hostname and an anchored
// rule, when the stage parses it in Lenient mode, then the path rule blocks nothing, the hostname and the rule stay, and the
// same lines without the header (no Adblock rule left either) keep Lenient's host cut.
func TestAnAdblockFeedIsParsedAsAdblock(t *testing.T) {
	icann, err := feedparse.LoadICANNTLDs("../../../../src/usr/local/pkg/pfblockerng/core/share/dnsbl_psl")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, source, want string }{
		{"with the header", "[Adblock Plus 2.0]\n.imgur.com/lumbar.gif\nimgur.com\n||mp.imgur.com^\n",
			"[\"d\",\"imgur.com\"]\n[\"a\",\"||mp.imgur.com^\"]\n"},
		{"by an Adblock rule", ".imgur.com/lumbar.gif\nexample.org\n||mp.imgur.com^\n",
			"[\"d\",\"example.org\"]\n[\"a\",\"||mp.imgur.com^\"]\n"},
		{"neither", ".imgur.com/lumbar.gif\nexample.org\n", "[\"d\",\"imgur.com\"]\n[\"d\",\"example.org\"]\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stage, _, source := localStage(t)
			stage.ParseMode, stage.ICANN = feedparse.ParseLenient, icann
			feed := testFeed("dnsbl", "enabled", "auto", "file://"+source)
			writeFile(t, source, tc.source)
			if got := runs(stage, feed, "none"); got.Outcome != "changed" {
				t.Fatalf("Run = %+v", got)
			}
			if got := readFile(t, filepath.Join(stage.Dirs["ipv4"], feed.Stem+".parsed.ndjson")); got != tc.want {
				t.Errorf("rows = %q, want %q", got, tc.want)
			}
		})
	}
}

// Scenario: a custom list is an Adblock feed only by its header (#4273, as pfb_dnsbl_feed_has_abp_header() decides it).
// Given a custom list holding an Adblock rule, a path line and a hostname under a TLD that is not ICANN, when the stage parses
// it in Lenient mode, then the path line keeps Lenient's host cut and the hostname stays: the list is not parsed as Adblock.
func TestACustomListIsAdblockOnlyByItsHeader(t *testing.T) {
	stage, _, source := localStage(t)
	icann, err := feedparse.LoadICANNTLDs("../../../../src/usr/local/pkg/pfblockerng/core/share/dnsbl_psl")
	if err != nil {
		t.Fatal(err)
	}
	stage.ParseMode, stage.ICANN = feedparse.ParseLenient, icann
	feed := testFeed("dnsbl", "enabled", "auto", "file://"+source)
	feed.Origin, feed.Text, feed.Source = feedset.Typed, "||ads.example.com^\nimgur.com/lumbar.gif\nrouter.lan\n", ""
	if got := runs(stage, feed, "none"); got.Outcome != "changed" {
		t.Fatalf("Run = %+v", got)
	}
	want := "[\"a\",\"||ads.example.com^\"]\n[\"d\",\"imgur.com\"]\n[\"d\",\"router.lan\"]\n"
	if got := readFile(t, filepath.Join(stage.Dirs["ipv4"], feed.Stem+".parsed.ndjson")); got != want {
		t.Errorf("rows = %q, want %q", got, want)
	}
}

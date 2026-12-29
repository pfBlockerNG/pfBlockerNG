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

// GIVEN a Custom Source with a leading dot, which stands for all subdomains too (issue #6119) WHEN it is parsed THEN its rows keep the dot, AND
// those of a downloaded list with the same lines do not.
func TestOnlyACustomSourceKeepsTheLeadingDot(t *testing.T) {
	const text = ".example.com\n.xyz\nexample.net\n"
	for origin, want := range map[feedset.Origin]string{
		feedset.Typed:    "[\"d\",\".example.com\"]\n[\"d\",\".xyz\"]\n[\"d\",\"example.net\"]\n",
		feedset.Download: "[\"d\",\"example.com\"]\n[\"d\",\"example.net\"]\n",
	} {
		stage, _, source := localStage(t)
		writeFile(t, source, text)
		feed := testFeed("dnsbl", "enabled", "auto", "file://"+source)
		if feed.Origin = origin; origin == feedset.Typed {
			feed.Text, feed.Source = text, ""
		}
		if got := runs(stage, feed, "none"); got.Outcome != "changed" {
			t.Fatalf("origin %v: Run = %+v", origin, got)
		}
		if got := readFile(t, filepath.Join(stage.Dirs["ipv4"], feed.Stem+".parsed.ndjson")); got != want {
			t.Errorf("origin %v: rows = %q, want %q", origin, got, want)
		}
	}
}

// GIVEN a name under a top-level domain that the ICANN section lacks, below an Adblock header WHEN it is parsed THEN a Custom Source keeps it, as its
// save takes it, AND a downloaded list does not (issue #6162).
func TestACustomSourceKeepsAnyTopLevelDomain(t *testing.T) {
	const text = "[Adblock Plus]\ndevice.lan\nnas.lan^\nshop.example.com\n"
	for origin, want := range map[feedset.Origin]string{
		feedset.Typed:    "[\"d\",\"device.lan\"]\n[\"a\",\"||nas.lan^\"]\n[\"d\",\"shop.example.com\"]\n",
		feedset.Download: "[\"d\",\"shop.example.com\"]\n",
	} {
		stage, _, source := localStage(t)
		stage.ICANN = icannOf(t, "com")
		writeFile(t, source, text)
		feed := testFeed("dnsbl", "enabled", "auto", "file://"+source)
		if feed.Origin = origin; origin == feedset.Typed {
			feed.Text, feed.Source = text, ""
		}
		if got := runs(stage, feed, "none"); got.Outcome != "changed" {
			t.Fatalf("origin %v: Run = %+v", origin, got)
		}
		if got := readFile(t, filepath.Join(stage.Dirs["ipv4"], feed.Stem+".parsed.ndjson")); got != want {
			t.Errorf("origin %v: rows = %q, want %q", origin, got, want)
		}
		if got := feedparse.AnyTLD.String(); got == "" {
			t.Error("the record of the parse settings does not name the TLDs of a Custom Source")
		}
	}
}

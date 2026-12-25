package feedstage

import (
	"path/filepath"
	"testing"
)

// Issue #5909: which lists were made with other settings than those of now.

// WHEN the list of a feed is empty because its AS has no prefix of the family THEN it counts as changed only once a setting has changed.
func TestAListWithNoPrefixOfTheFamilyIsNoChangedSetting(t *testing.T) {
	stage := testStage(t)
	stage.Fetcher.ASNCSV = filepath.Join(t.TempDir(), "asn.csv")
	writeFile(t, stage.Fetcher.ASNCSV, "2001:db8::,2001:db8::ffff,AS64500,V6Only,v6.example\n")
	feed := testFeed("ipv4", "enabled", "whois", "AS64500")
	if got := run(stage, feed, "none"); got.Disposition != "changed" {
		t.Fatalf("the first run = %+v, want changed", got)
	}
	if stage.SettingsChanged(feed) {
		t.Error("the same settings: expected no change")
	}
	stage.Config.Suppression, stage.Config.FloorV4 = true, 16
	if !stage.SettingsChanged(feed) {
		t.Error("another CIDR limit: expected a change")
	}
}

// Scenario: the pre-script of a feed on Hold disappears
// GIVEN a feed on Hold whose list a pre-script made
// WHEN the script is gone and the feed runs THEN it is held with that list, as a parse would fail.
func TestAFeedOnHoldWhosePreScriptIsGoneStaysHeld(t *testing.T) {
	stage := testStage(t)
	dir := t.TempDir()
	stage.Paths.ScriptDirs = []string{dir}
	script := filepath.Join(dir, "ip_pre_a.star")
	writeFile(t, script, "def transform(text, family):\n    return [\"7.7.7.1\"]\n")
	feed := testFeed("ipv4", "hold", "auto", "")
	feed.PreScript = "ip_pre_a.star"
	list := filepath.Join(stage.Paths.FeedDir, "feed_v4.parsed.ip")
	writeFile(t, filepath.Join(stage.Paths.FeedDir, "feed_v4.orig"), "1.2.3.4\n")
	if got := run(stage, feed, "parse"); got.Disposition == "failed" || readFile(t, list) != "7.7.7.1\n" {
		t.Fatalf("the parse with the script = %+v, list %q", got, readFile(t, list))
	}
	feed.PreScript = "ip_pre_gone.star"
	if got := run(stage, feed, "none"); got.Disposition != "held" || readFile(t, list) != "7.7.7.1\n" {
		t.Errorf("without the script = %+v, list %q, want it held with its list", got, readFile(t, list))
	}
}

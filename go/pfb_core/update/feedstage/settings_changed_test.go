package feedstage

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse"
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

// WHEN the ICANN TLDs cannot be loaded THEN no DNSBL list counts as made with other settings, on Hold neither, as a parse would leave the
// Adblock hostnames out; WHEN another set of them is loaded THEN it does.
func TestADNSBLListIsNotParsedAgainWithoutTheICANNTLDs(t *testing.T) {
	stage := testStage(t)
	stage.Config.ICANN = icannOf(t, "com")
	feed := testFeed("dnsbl", "hold", "auto", "")
	list := filepath.Join(stage.Paths.FeedDir, "feed.parsed.ndjson")
	writeFile(t, filepath.Join(stage.Paths.FeedDir, "feed.orig"), "||ads.com^\n")
	if got := run(stage, feed, "parse"); got.Disposition == "failed" {
		t.Fatalf("the parse = %+v", got)
	}
	made := readFile(t, list)
	for _, missing := range []*feedparse.ICANNTLDs{nil, icannOf(t)} {
		stage.Config.ICANN = missing
		if got := run(stage, feed, "none"); stage.SettingsChanged(feed) || got.Disposition != "held" || readFile(t, list) != made {
			t.Errorf("without the TLDs: changed %v, the run = %+v", stage.SettingsChanged(feed), got)
		}
	}
	if stage.Config.ICANN = icannOf(t, "com", "org"); !stage.SettingsChanged(feed) {
		t.Error("with other TLDs: expected a change")
	}
}

// WHEN an administrator edits a Starlark script in the second script folder THEN the list that it made counts as changed.
func TestAStarlarkScriptCountsInEachFolder(t *testing.T) {
	stage := testStage(t)
	stage.Paths.ScriptDirs = []string{t.TempDir(), t.TempDir()}
	writeFile(t, filepath.Join(stage.Paths.ScriptDirs[0], "ip_pre_shipped.star"), "def transform(text, family):\n    return []\n")
	script := filepath.Join(stage.Paths.ScriptDirs[1], "ip_pre_own.star")
	writeFile(t, script, "def transform(text, family):\n    return [\"7.7.7.1\"]\n")
	feed := testFeed("ipv4", "enabled", "auto", "")
	feed.PreScript = "ip_pre_own.star"
	writeFile(t, filepath.Join(stage.Paths.FeedDir, "feed_v4.orig"), "1.2.3.4\n")
	if got := run(stage, feed, "parse"); got.Disposition == "failed" || stage.SettingsChanged(feed) {
		t.Fatalf("the parse = %+v, changed %v", got, stage.SettingsChanged(feed))
	}
	writeFile(t, script, "def transform(text, family):\n    return [\"7.7.7.2\"]\n")
	next := &Stage{Paths: stage.Paths, Fetcher: stage.Fetcher, Config: stage.Config}
	if !next.SettingsChanged(feed) {
		t.Error("the edited script: expected a change")
	}
}

// WHEN a post-script ran for a DNSBL feed THEN its list counts as made with that script, and as changed once the script is edited.
func TestADNSBLListRecordsItsPostScript(t *testing.T) {
	stage := testStage(t)
	stage.Config.ICANN = icannOf(t, "com")
	stage.Paths.ScriptDirs = []string{t.TempDir()}
	script := filepath.Join(stage.Paths.ScriptDirs[0], "dnsbl_post_own.sh")
	write := func(text string) {
		writeFile(t, script, text)
		if err := os.Chmod(script, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("#!/bin/sh\nexit 0\n")
	feed := testFeed("dnsbl", "enabled", "auto", "")
	feed.PostScript = "dnsbl_post_own.sh"
	writeFile(t, filepath.Join(stage.Paths.FeedDir, "feed.orig"), "ads.com\n")
	if got := run(stage, feed, "parse"); got.Disposition == "failed" || got.PostScriptFailed || stage.SettingsChanged(feed) {
		t.Fatalf("the parse = %+v, changed %v", got, stage.SettingsChanged(feed))
	}
	write("#!/bin/sh\ntrue\n")
	if !stage.SettingsChanged(feed) {
		t.Error("the edited script: expected a change")
	}
}

// Scenario: the source and a setting of a feed on Hold change
// WHEN the feed runs THEN the list that its former source gave stays, and a forced download that fails does not change that;
// WHEN the feed has its former source again THEN its saved download is parsed with the setting.
func TestAHeldDownloadOfAnotherSourceIsNotParsedForAChangedSetting(t *testing.T) {
	stage := testStage(t)
	feed := testFeed("ipv4", "hold", "auto", "https://127.0.0.1:1/list")
	list, source := filepath.Join(stage.Paths.FeedDir, "feed_v4.parsed.ip"), feed.Source
	writeFile(t, filepath.Join(stage.Paths.FeedDir, "feed_v4.orig"), "5.0.0.0/8\n")
	identity, ok := stage.SourceIdentity(feed)
	if !ok {
		t.Fatal("the feed has no source")
	}
	writeFile(t, filepath.Join(stage.Paths.FeedDir, "feed_v4"+CopySource), identity)
	if got := run(stage, feed, "parse"); got.Disposition == "failed" {
		t.Fatalf("the parse = %+v", got)
	}
	made := readFile(t, list)
	stage.Config.Suppression, stage.Config.FloorV4 = true, 16
	feed.Source = "https://127.0.0.1:1/moved"
	for _, change := range []Change{{Force: "none"}, {Force: "download", AllFeeds: true}, {Force: "none"}} {
		got := stage.Run(t.Context(), feed, change)
		if (got.Disposition == "failed") != change.AllFeeds || readFile(t, list) != made {
			t.Errorf("%+v = %+v, list %q, want %q", change, got, readFile(t, list), made)
		}
	}
	feed.Source = source
	if got := run(stage, feed, "none"); got.Disposition != "reparsed" || readFile(t, list) == made {
		t.Errorf("the former source = %+v, list %q", got, readFile(t, list))
	}
}

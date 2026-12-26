package feedstage

import (
	"os"
	"path/filepath"
	"testing"
)

// Issue #6095: a feed's URL changed, and its saved download is still that of the former one.

// Scenario Outline: a setting changes too, and something else than before would read the saved download
// GIVEN a feed with its list and its saved download
// WHEN its URL, what reads its download, a list script and its CIDR limit change, and it runs without the new source answering
// THEN its list stays, and so do the files that all ET IQRisk feeds share; a feed whose URL alone changed follows the limit.
func TestASettingWaitsWithTheURLWhenSomethingElseWouldReadTheDownload(t *testing.T) {
	const nowhere = "https://127.0.0.1:1"
	for name, tc := range map[string]struct {
		download, format, source string // before
		change                   func(f *Feed)
		made, limited            string // the list before, and after when it follows the limit
	}{
		"another format": {"1.2.3.4 5.6.7.8\n5.0.0.0/8\n", "auto", "/list.txt",
			func(f *Feed) { f.Source, f.Format = nowhere+"/moved.txt", "regex" }, "1.2.3.4\n5.0.0.0/8\n", ""},
		"an extension that chooses another parser": {"1.2.3.4 5.6.7.8\n5.0.0.0/8\n", "auto", "/list.txt",
			func(f *Feed) { f.Source = nowhere + "/moved.csv" }, "1.2.3.4\n5.0.0.0/8\n", ""},
		"a GeoIP feed made one of a URL": {"5.0.0.0/8\n", "geoip", "NL",
			func(f *Feed) { f.Source, f.Format = nowhere+"/moved.txt", "auto" }, "5.0.0.0/8\n", ""},
		"an ET IQRisk URL": {"5.0.0.0/8\n", "auto", "/list.txt",
			func(f *Feed) { f.Source = nowhere + "/iprepdata.txt" }, "5.0.0.0/8\n", ""},
		"the URL alone": {"5.0.0.0/8\n", "auto", "/list.txt",
			func(f *Feed) { f.Source = nowhere + "/moved.txt" }, "5.0.0.0/8\n", "5.0.0.0/32\n"},
		"another format that the same parser reads": {"5.0.0.0/8\n", "auto", "/list",
			func(f *Feed) { f.Source, f.Format = nowhere+"/moved.txt", "regex" }, "5.0.0.0/8\n", "5.0.0.0/32\n"},
	} {
		for kept, keep := range map[string]func(f *Feed){"scheduled": func(*Feed) {}, "Never": func(f *Feed) { f.Never = true }, "Hold": func(f *Feed) { f.State = "hold" }} {
			for when, change := range map[string]Change{
				"not asked":                      {Verdict: VerdictUnchanged, Force: "none"},
				"past the failure limit":         {Verdict: VerdictUnchanged, Force: "none", Checked: true},
				"a check that fails":             {Verdict: VerdictFailed, Reason: "feed_probe_failed", Force: "none"},
				"a download that fails":          {Verdict: VerdictChanged, Force: "none"},
				"a forced download":              {Force: "download"},
				"a forced download of all feeds": {Force: "download", AllFeeds: true},
			} {
				t.Run(name+", "+kept+", "+when, func(t *testing.T) {
					srv, _ := etServer(t, gzipped(t, tc.download)) // an archive, of which the .raw is kept
					stage := testStage(t)
					shared := t.TempDir()
					stage.Fetcher.ETDir, stage.Fetcher.ETMatchFile = shared, filepath.Join(shared, "match.txt")
					stage.Fetcher.ETBlock, stage.Fetcher.ETMatch = []string{"ET_Cnc"}, []string{"ET_Bot"}
					stage.Paths.GeoIPDir, stage.Paths.ScriptDirs = t.TempDir(), []string{t.TempDir()}
					stage.Fetcher.Policy.LocalDirs = []string{stage.Paths.GeoIPDir}
					writeFile(t, filepath.Join(stage.Paths.GeoIPDir, "NL_v4.txt"), tc.download)
					writeFile(t, filepath.Join(stage.Paths.ScriptDirs[0], "ip_pre_own.star"), "def transform(text, family):\n    return [text]\n")
					source := tc.source
					if tc.format != "geoip" {
						source = srv.URL + source
					}
					feed := testFeed("ipv4", "enabled", tc.format, source)
					list := filepath.Join(stage.Paths.FeedDir, "feed_v4.parsed.ip")
					if got := run(stage, feed, "download"); got.Disposition != "changed" || readFile(t, list) != tc.made {
						t.Fatalf("the first download = %+v, list %q", got, readFile(t, list))
					}
					for _, file := range []string{"ET_Cnc.txt", "match.txt"} {
						writeFile(t, filepath.Join(shared, file), "192.0.2.1\n")
					}

					keep(&feed)
					tc.change(&feed)
					feed.PreScript = "ip_pre_own.star"
					stage.Config.Suppression, feed.SuppressionCIDR = true, 16
					want := tc.limited
					if want == "" {
						want = tc.made
					}
					stage.Run(t.Context(), feed, change)
					if got := readFile(t, list); got != want {
						t.Errorf("the list is %q, want %q", got, want)
					}
					for _, file := range []string{"ET_Cnc.txt", "match.txt"} {
						if got, _ := os.ReadFile(filepath.Join(shared, file)); string(got) != "192.0.2.1\n" {
							t.Errorf("%s is %q, want it left alone", file, got)
						}
					}
				})
			}
		}
	}
}

// WHEN a Reload parsed the saved download as the new URL and format say THEN a setting that changes after that is followed.
func TestAReloadMakesTheNewFormatTheReaderOfTheDownload(t *testing.T) {
	stage, feed, source := localStage(t)
	writeFile(t, source, "5.0.0.0/8\n")
	run(stage, feed, "download")
	feed.Source, feed.Format = "https://127.0.0.1:1/moved.txt", "regex"
	run(stage, feed, "parse")
	stage.Config.Suppression, feed.SuppressionCIDR = true, 16
	if !stage.SettingsChanged(feed) {
		t.Error("the limit after a Reload: expected a changed setting")
	}
}

// WHEN the record of an earlier version does not say what read the download THEN a feed whose URL changed is left alone, and one whose URL did
// not follows its settings.
func TestADownloadWithoutARecordedReaderWaitsForItsURL(t *testing.T) {
	stage, feed, source := localStage(t)
	writeFile(t, source, "5.0.0.0/8\n")
	run(stage, feed, "download")
	record := filepath.Join(stage.Paths.FeedDir, "feed_v4.parsed.src.xxhash128")
	writeFile(t, record, readFile(t, record)[:32])
	if stage.SettingsChanged(feed) {
		t.Error("the same settings: expected no change")
	}
	stage.Config.Suppression, feed.SuppressionCIDR = true, 16
	if !stage.SettingsChanged(feed) {
		t.Error("another limit: expected a change")
	}
	if feed.Source = "https://127.0.0.1:1/moved.txt"; stage.SettingsChanged(feed) {
		t.Error("another URL too: expected the feed left alone")
	}
}

// Scenario Outline: the parse of the bytes that Core has fails, and a setting changed (issue #6095)
// WHEN the source was unchanged, or gave the same bytes again THEN the script ran once: the same parse is not tried twice.
// WHEN the source gave other bytes THEN the saved copy is tried too.
func TestTheSameBytesAreParsedOnce(t *testing.T) {
	for name, tc := range map[string]struct {
		download string
		change   Change
		hold     bool
		runs     string
	}{
		"a check that finds no change":  {"5.0.0.0/8\n", Change{Verdict: VerdictUnchanged, Force: "none", Checked: true}, false, "x\n"},
		"on Hold":                       {"5.0.0.0/8\n", Change{Force: "none"}, true, "x\n"},
		"a Reload":                      {"5.0.0.0/8\n", Change{Force: "parse"}, false, "x\n"},
		"a download of the same bytes":  {"5.0.0.0/8\n", Change{Force: "download"}, false, "x\n"},
		"a download of another content": {"6.0.0.0/8\n", Change{Force: "download"}, false, "x\nx\n"},
	} {
		t.Run(name, func(t *testing.T) {
			stage, feed, source := localStage(t)
			writeFile(t, source, "5.0.0.0/8\n")
			if got := run(stage, feed, "download"); got.Disposition != "changed" {
				t.Fatalf("the first download = %+v", got)
			}
			runs := filepath.Join(t.TempDir(), "runs")
			script := filepath.Join(stage.Paths.ScriptDirs[0], "ip_pre_own.sh")
			writeFile(t, script, "#!/bin/sh\necho x >> '"+runs+"'\nexit 1\n")
			if err := os.Chmod(script, 0o755); err != nil {
				t.Fatal(err)
			}
			writeFile(t, source, tc.download)
			feed.PreScript = "ip_pre_own.sh"
			if tc.hold {
				feed.State = "hold"
			}
			stage.Config.Suppression, feed.SuppressionCIDR = true, 16
			got := stage.Run(t.Context(), feed, tc.change)
			if got.Disposition != "failed" || got.Reason != "script_failed" {
				t.Errorf("the run = %+v, want the script's failure", got)
			}
			if got := readFile(t, runs); got != tc.runs {
				t.Errorf("the script ran as %q, want %q", got, tc.runs)
			}
		})
	}
}

// WHEN a download without any entry is the one that Core has THEN it is parsed once, and stands for the changed setting.
func TestAnEmptyDownloadThatCoreHasIsParsedOnce(t *testing.T) {
	stage, feed, source := localStage(t)
	stage.Config.Suppression = true
	list := filepath.Join(stage.Paths.FeedDir, "feed_v4.parsed.ip")
	writeFile(t, source, "5.0.0.0/8\n")
	run(stage, feed, "download")
	writeFile(t, source, "0.0.0.0\n")
	run(stage, feed, "download")
	feed.SuppressionCIDR = 16
	got := run(stage, feed, "download")
	if got.Disposition != "empty" || !got.SameCopy || stage.SettingsChanged(feed) || readFile(t, list) != "5.0.0.0/8\n" {
		t.Errorf("the run = %+v, changed %v, list %q", got, stage.SettingsChanged(feed), readFile(t, list))
	}
}

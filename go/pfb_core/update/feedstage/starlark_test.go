package feedstage

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse"
)

// A .star pre-script is run by Core's own child, not executed as a program: it needs no execute bit, and the rows its
// transform returns are what the feed is parsed from. A failing one fails the script stage and keeps the feed's last
// artifacts.
func TestRunsAStarlarkPreScriptInCore(t *testing.T) {
	scriptDir := t.TempDir()
	for name, body := range map[string]string{
		"ip_pre_rewrite.star": "def transform(text, family):\n    return [\"203.0.113.88\"] if family == \"_v4\" else []\n",
		"ip_pre_fails.star":   "def transform(text, family):\n    fail(\"no prefixes matched\")\n",
	} {
		if err := os.WriteFile(filepath.Join(scriptDir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	stage := testStage(t)
	stage.Paths.ScriptDirs = []string{scriptDir}
	feed := testFeed("ipv4", "enabled", "auto", "http://example.test/feed")
	feed.PreScript = "ip_pre_rewrite.star"
	writeFile(t, filepath.Join(stage.Paths.FeedDir, "feed_v4.orig"), "203.0.113.1\n")
	if got := run(stage, feed, "parse"); got.Disposition != "reparsed" || got.PreScriptFailed {
		t.Fatalf("Starlark pre-script run = %+v", got)
	}
	if data := readFile(t, filepath.Join(stage.Paths.FeedDir, "feed_v4.parsed.ip")); data != "203.0.113.88\n" {
		t.Fatalf("parsed bytes = %q, want the transform's rows", data)
	}

	bad := testStage(t)
	bad.Paths.ScriptDirs = []string{scriptDir}
	feed.PreScript = "ip_pre_fails.star"
	writeFile(t, filepath.Join(bad.Paths.FeedDir, "feed_v4.orig"), "203.0.113.5\n")
	parsed := filepath.Join(bad.Paths.FeedDir, "feed_v4.parsed.ip")
	writeFile(t, parsed, "203.0.113.6\n")
	if got := run(bad, feed, "parse"); got.Disposition != "failed" || !got.PreScriptFailed || got.Stage != "script" {
		t.Fatalf("failing Starlark pre-script run = %+v", got)
	}
	if data := readFile(t, parsed); data != "203.0.113.6\n" {
		t.Fatalf("a failed Starlark pre-script changed the parsed list: %q", data)
	}
}

// Core looks for no CSV format in the rows of a shipped pre-script, which has read the list's columns already (issue #6138). So no
// address of the list, which its provider or a phisher writes, can make Core drop the rows after it. The rows of a user's own script
// can still be CSV, and so can a feed without a script.
func TestAShippedPreScriptsRowsAreNoCSV(t *testing.T) {
	const otx = "Indicator type,Indicator,Description\ndomain,b.example.com,x\n"
	for name, tc := range map[string]struct{ script, feed, want string }{
		"an address like the header of a format": {"dnsbl_pre_pfB_Test.star", "https://a.example.com/timestamp,,\nb.example.com\n", "[\"d\",\"a.example.com\"]\n[\"d\",\"b.example.com\"]\n"},
		"one without a scheme":                   {"dnsbl_pre_pfB_Test.star", "a.example.com?key=timestamp,1,2\nb.example.com\n", "[\"d\",\"a.example.com\"]\n[\"d\",\"b.example.com\"]\n"},
		"the comment that names a format":        {"dnsbl_pre_pfB_Test.star", "#family,type,url,status,first_seen,first_active,last_active,last_update\nb.example.com\n", "[\"d\",\"b.example.com\"]\n"},
		"a feed without a script":                {"", otx, "[\"d\",\"b.example.com\"]\n"},
		"a user's own script":                    {"dnsbl_pre_own.star", otx, "[\"d\",\"b.example.com\"]\n"},
	} {
		t.Run(name, func(t *testing.T) {
			stage, _, source := localStage(t)
			dir := t.TempDir()
			if tc.script != "" {
				writeFile(t, filepath.Join(dir, tc.script), "def transform(text, family):\n    return text.splitlines()\n")
			}
			stage.Paths.ScriptDirs, stage.Config.ParseMode = []string{dir}, feedparse.ParseLenient
			feed := testFeed("dnsbl", "enabled", "auto", "file://"+source)
			feed.PreScript = tc.script
			writeFile(t, source, tc.feed)
			if got := run(stage, feed, "none"); got.Disposition != "changed" {
				t.Fatalf("Run = %+v", got)
			}
			if got := readFile(t, filepath.Join(stage.Paths.FeedDir, feed.Name+".parsed.ndjson")); got != tc.want {
				t.Errorf("rows = %q, want %q", got, tc.want)
			}
		})
	}
}

// WHEN a shipped pre-script is selected for a feed or removed from it THEN its list does not count as made with other settings: a
// changed script waits for the feed's own time (issue #6095). WHEN a setting changes THEN it does.
func TestAShippedPreScriptIsNoSettingOfTheParse(t *testing.T) {
	stage, dir := testStage(t), t.TempDir()
	writeFile(t, filepath.Join(dir, "dnsbl_pre_pfB_Test.star"), "def transform(text, family):\n    return text.splitlines()\n")
	stage.Paths.ScriptDirs, stage.Config.ICANN = []string{dir}, icannOf(t, "com")
	writeFile(t, filepath.Join(stage.Paths.FeedDir, "feed.orig"), "b.example.com\n")
	feed := testFeed("dnsbl", "enabled", "auto", "")
	for _, scripts := range [][2]string{{"dnsbl_pre_pfB_Test.star", ""}, {"", "dnsbl_pre_pfB_Test.star"}} {
		feed.PreScript = scripts[0]
		if got := run(stage, feed, "parse"); got.Disposition == "failed" || stage.SettingsChanged(feed) {
			t.Fatalf("the parse with %q = %+v, changed %v", scripts[0], got, stage.SettingsChanged(feed))
		}
		if feed.PreScript = scripts[1]; stage.SettingsChanged(feed) {
			t.Errorf("%q instead of %q: expected no change", scripts[1], scripts[0])
		}
	}
	if stage.Config.Suppression = !stage.Config.Suppression; !stage.SettingsChanged(feed) {
		t.Error("Suppression: expected a change")
	}
}

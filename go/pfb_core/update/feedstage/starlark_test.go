package feedstage

import (
	"os"
	"path/filepath"
	"testing"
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

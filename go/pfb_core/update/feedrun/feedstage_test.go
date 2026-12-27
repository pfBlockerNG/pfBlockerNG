package feedrun

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
)

// testStage is a stage over a fresh folder for every type whose fetcher reaches the loopback test servers by name: the feed URLs name
// feed.example, which the vetting resolver answers with 127.0.0.1 (allow-listed) and a public address.
func testStage(t *testing.T) *Stage {
	t.Helper()
	dir := t.TempDir()
	return &Stage{
		Dirs: map[string]string{"ipv4": dir, "ipv6": dir, "dnsbl": dir},
		Fetcher: &feedfetch.Fetcher{
			Policy: feedfetch.Policy{
				Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
				Resolve: func(context.Context, string) ([]netip.Addr, error) {
					return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("1.1.1.1")}, nil
				},
			},
			RetryDelay: time.Nanosecond,
		},
	}
}

// testFeed is a feed of kind (ipv4, ipv6 or dnsbl) that a group denies with.
func testFeed(kind, state, format, source string) feedset.List {
	stem := "feed" + familySuffix(kind)
	return feedset.List{Kind: kind, Stem: stem, Name: stem, Origin: feedset.Download, State: state, Format: format, Denies: true,
		Source: strings.Replace(source, "127.0.0.1", "feed.example", 1)}
}

// typedFeed is a Custom Source of IPv4 addresses.
func typedFeed(text string) feedset.List {
	return feedset.List{Kind: "ipv4", Stem: "Test_custom_v4", Name: "Test_custom_v4", Origin: feedset.Typed, State: "enabled", Text: text, Denies: true}
}

// typedList has the run of typedFeed(text).
func typedList(text string) *feedset.List { l := typedFeed(text); return &l }

// runs is one feed of an Update: due (none), or as a Reload (parse), a forced download (download) or both.
func runs(s *Stage, f feedset.List, force string) Result {
	job := map[string]Job{"none": {Ask: Check}, "saved": {}, "parse": {Parse: true}, "download": {Ask: Anew}, "both": {Ask: Anew, Parse: true}}[force]
	return s.Run(context.Background(), &f, job)
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", filepath.Base(path), err)
	}
	return string(data)
}

func TestProbeReuseAndForceModes(t *testing.T) {
	var requests, conditional atomic.Int32
	secret := "feed-secret-never-return"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("If-None-Match") != "" {
			conditional.Add(1)
		}
		w.Header().Set("ETag", `"same"`)
		_, _ = w.Write([]byte("203.0.113.1\n"))
	}))
	defer server.Close()
	stage := testStage(t)
	var updateLog strings.Builder
	stage.Log = &updateLog
	feed := testFeed("ipv4", "enabled", "auto", server.URL+"/feed")
	feed.Username, feed.Password = "user", secret
	dir := stage.Dirs["ipv4"]
	writeFile(t, filepath.Join(dir, "feed_v4.orig"), "203.0.113.2\n")

	first := runs(stage, feed, "none")
	if first.Outcome != "changed" || requests.Load() != 1 {
		t.Fatalf("first probe+ingest = %+v after %d HTTP requests, want changed/one entry/one request", first, requests.Load())
	}
	if got := readFile(t, filepath.Join(dir, "feed_v4.orig.etag")); got != `"same"` {
		t.Fatalf("the changed probe's ETag = %q, want it beside the published baseline", got)
	}
	if got := readFile(t, filepath.Join(dir, "feed_v4.parsed.ip")); got != "203.0.113.1\n" {
		t.Fatalf("parsed IP artifact = %q", got)
	}
	// feed.Source is the URL Run receives: testFeed names the host feed.example, so server.URL is not it.
	if raw, _ := json.Marshal(first); strings.Contains(string(raw), secret) {
		t.Fatalf("the result exposed the password: %s", raw)
	} else if strings.Contains(string(raw), feed.Source) {
		t.Fatalf("the result exposed the URL %q: %s", feed.Source, raw)
	}

	if got := runs(stage, feed, "none"); got.Outcome != "unchanged" || requests.Load() != 2 || conditional.Load() != 1 {
		t.Fatalf("unchanged probe = %+v after %d requests (%d conditional), want one conditional request", got, requests.Load(), conditional.Load())
	}
	if got := runs(stage, feed, "parse"); got.Outcome != "reparsed" || requests.Load() != 2 {
		t.Fatalf("parse force = %+v after %d HTTP requests, want reparsed without a request", got, requests.Load())
	}
	if got := runs(stage, feed, "download"); got.Outcome != "unchanged" || requests.Load() != 3 || conditional.Load() != 1 {
		t.Fatalf("download force = %+v after %d requests (%d conditional), want one unconditional fetch and no parse", got, requests.Load(), conditional.Load())
	}
	if got := runs(stage, feed, "both"); got.Outcome != "changed" || requests.Load() != 4 || conditional.Load() != 1 {
		t.Fatalf("both force = %+v after %d requests (%d conditional), want one unconditional fetch", got, requests.Load(), conditional.Load())
	}
	if strings.Contains(updateLog.String(), secret) {
		t.Fatalf("the log exposed the password: %s", updateLog.String())
	}
	if strings.Contains(updateLog.String(), feed.Source) {
		t.Fatalf("the log exposed the URL %q: %s", feed.Source, updateLog.String())
	}
}

func TestProxyUnusableRefusesWithoutDialingAndKeepsLastGood(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte("203.0.113.9\n"))
	}))
	defer server.Close()
	stage := testStage(t)
	stage.Fetcher.ProxyUnusable = true
	feed := testFeed("ipv4", "enabled", "auto", server.URL+"/feed")
	orig := filepath.Join(stage.Dirs["ipv4"], "feed_v4.orig")
	parsed := filepath.Join(stage.Dirs["ipv4"], "feed_v4.parsed.ip")
	writeFile(t, orig, "203.0.113.1\n")
	writeFile(t, parsed, "203.0.113.1\n")
	for _, force := range []string{"none", "download"} {
		if got := runs(stage, feed, force); got.Outcome != "failed" || got.Reason != "proxy_unusable" {
			t.Fatalf("run(%q) with an unusable proxy = %+v; want failed/proxy_unusable", force, got)
		}
	}
	if requests.Load() != 0 {
		t.Fatalf("a run with an unusable proxy sent %d direct requests, want none", requests.Load())
	}
	for path, want := range map[string]string{orig: "203.0.113.1\n", parsed: "203.0.113.1\n"} {
		if got := readFile(t, path); got != want {
			t.Fatalf("%s = %q after a proxy refusal, want last-known-good %q", filepath.Base(path), got, want)
		}
	}
}

// WHEN there is no saved copy, and the source is not to be asked THEN the run does nothing, and asks nothing.
func TestAFeedWithoutACopyIsHeldUntilItsSourceIsAsked(t *testing.T) {
	stage, feed, source := localStage(t)
	writeFile(t, source, "198.51.100.1\n")
	for _, force := range []string{"saved", "parse"} {
		if got := runs(stage, feed, force); got.Outcome != "held" {
			t.Errorf("%s: the run = %+v, want held", force, got)
		}
	}
	if entries, err := os.ReadDir(stage.Dirs["ipv4"]); err != nil || len(entries) != 0 {
		t.Errorf("the folder holds %v (%v), want nothing", entries, err)
	}
}

func TestDNSBLPublishesBothEmptyFamilySignalsAndRetainsThemOnFailure(t *testing.T) {
	var fail atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			http.Error(w, "rejected", http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte("example.test\n"))
	}))
	defer server.Close()
	stage := testStage(t)
	stage.DNSBLIP = true
	feed := testFeed("dnsbl", "enabled", "auto", server.URL+"/feed")
	result := runs(stage, feed, "none")
	if result.Outcome != "changed" {
		t.Fatalf("DNSBL result = %+v, want one row and explicit empty IP families", result)
	}
	names := []string{"feed.parsed.ndjson", "feed.parsed.v4.ip", "feed.parsed.v6.ip"}
	before := make(map[string]string, len(names))
	for _, name := range names {
		before[name] = readFile(t, filepath.Join(stage.Dirs["ipv4"], name))
		if strings.HasSuffix(name, ".ip") && before[name] != "" {
			t.Errorf("empty family side list %s = %q, want empty", name, before[name])
		}
	}
	fail.Store(true)
	if got := stage.Run(context.Background(), &feed, Job{Ask: Anew}); got.Outcome != "failed" || got.Stage != "fetch" {
		t.Fatalf("failed DNSBL run = %+v, want failed at the transfer", got)
	}
	for _, name := range names {
		if got := readFile(t, filepath.Join(stage.Dirs["ipv4"], name)); got != before[name] {
			t.Errorf("a failed DNSBL run changed %s: %q", name, got)
		}
	}
}

func TestRunsPreScriptAndKeepsOldArtifactsWhenItFails(t *testing.T) {
	scriptDir := t.TempDir()
	script := "#!/bin/sh\nprintf '%s\\n' '203.0.113.88' > \"$1\"\n"
	if err := os.WriteFile(filepath.Join(scriptDir, "ip_pre_rewrite.sh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	stage := testStage(t)
	stage.ScriptDirs = []string{scriptDir}
	feed := testFeed("ipv4", "enabled", "auto", "http://example.test/feed")
	feed.PreScript = "ip_pre_rewrite.sh"
	orig := filepath.Join(stage.Dirs["ipv4"], "feed_v4.orig")
	writeFile(t, orig, "203.0.113.1\n")
	if got := runs(stage, feed, "parse"); got.Outcome != "reparsed" || got.PreScriptFailed {
		t.Fatalf("successful pre-script run = %+v", got)
	}
	if data := readFile(t, filepath.Join(stage.Dirs["ipv4"], "feed_v4.parsed.ip")); data != "203.0.113.88\n" {
		t.Fatalf("pre-script parsed bytes = %q", data)
	}
	if data := readFile(t, orig); data != "203.0.113.1\n" {
		t.Fatalf("the pre-script changed the raw baseline: %q", data)
	}

	bad := testStage(t)
	bad.ScriptDirs = []string{scriptDir}
	if err := os.WriteFile(filepath.Join(scriptDir, "ip_pre_fails.sh"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	feed.PreScript = "ip_pre_fails.sh"
	badOrig := filepath.Join(bad.Dirs["ipv4"], "feed_v4.orig")
	badParsed := filepath.Join(bad.Dirs["ipv4"], "feed_v4.parsed.ip")
	writeFile(t, badOrig, "203.0.113.5\n")
	writeFile(t, badParsed, "203.0.113.6\n")
	if got := runs(bad, feed, "parse"); got.Outcome != "failed" || !got.PreScriptFailed || got.Stage != "script" {
		t.Fatalf("failing pre-script run = %+v", got)
	}
	for path, want := range map[string]string{badOrig: "203.0.113.5\n", badParsed: "203.0.113.6\n"} {
		if data := readFile(t, path); data != want {
			t.Fatalf("a pre-script failure changed %s: %q", filepath.Base(path), data)
		}
	}

	// A pre-script that is no file in the folders fails as one that ran and failed (#4381), with one log line that names it.
	missing := testStage(t)
	missing.ScriptDirs = []string{scriptDir}
	var log strings.Builder
	missing.Log = &log
	feed.PreScript = "ip_pre_missing.sh"
	writeFile(t, filepath.Join(missing.Dirs["ipv4"], "feed_v4.orig"), "203.0.113.5\n")
	writeFile(t, filepath.Join(missing.Dirs["ipv4"], "feed_v4.parsed.ip"), "203.0.113.6\n")
	if got := runs(missing, feed, "parse"); got.Outcome != "failed" || !got.PreScriptFailed || got.Stage != "script" {
		t.Fatalf("missing pre-script run = %+v, want it failed at the script", got)
	}
	if data := readFile(t, filepath.Join(missing.Dirs["ipv4"], "feed_v4.parsed.ip")); data != "203.0.113.6\n" {
		t.Fatalf("the list with the pre-script missing = %q, want the last one", data)
	}
	if strings.Count(log.String(), "ip_pre_missing.sh") != 1 {
		t.Fatalf("the log = %q, want one line naming the missing pre-script", log.String())
	}
}

// An unset or relative folder is refused before anything is touched: no default may name a host folder.
func TestUnsetPathsAreErrors(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name   string
		dirs   map[string]string
		feed   feedset.List
		reason string
	}{
		{"no folder", nil, testFeed("ipv4", "enabled", "auto", "http://example.test/feed"), "feed_directory_missing"},
		{"no folder of the type", map[string]string{"ipv6": dir}, testFeed("ipv4", "enabled", "auto", "http://example.test/feed"), "feed_directory_missing"},
		{"relative folder", map[string]string{"ipv4": "feeds"}, testFeed("ipv4", "enabled", "auto", "http://example.test/feed"), "feed_directory_invalid"},
		{"rsync without its program", map[string]string{"ipv4": dir}, testFeed("ipv4", "enabled", "rsync", "rsync://feed.example/list"), "rsync_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stage := testStage(t)
			stage.Dirs = tc.dirs
			got := runs(stage, tc.feed, "download")
			if got.Outcome != "failed" || got.Stage != "settings" || got.Reason != tc.reason {
				t.Fatalf("run = %+v; want a settings failure %s", got, tc.reason)
			}
			if entries, _ := os.ReadDir(dir); len(entries) != 0 {
				t.Fatalf("a refused feed left %d files in its folder", len(entries))
			}
		})
	}
}

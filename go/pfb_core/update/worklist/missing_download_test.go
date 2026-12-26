package worklist

import (
	"os"
	"testing"
)

// Issue #6116: the Update of the next quarter hour downloads a feed whose saved download is missing.

// quarterHours are the Updates of a quarter hour that name no feed A.
var quarterHours = map[string]Input{
	"another feed is due": {Trigger: "scheduled", Feeds: []string{"ipv4:B_v4"}},
	"an Extra is due":     {Trigger: "scheduled"},
	"nothing is due":      {Trigger: "retry"},
}

// Scenario Outline: the saved download of a feed is gone
// GIVEN a feed that is not due, also one set to Never or on Hold, with its list and without its saved download
// WHEN a quarter hour comes THEN its Update asks the source once, and the new list replaces the last one;
// WHEN the next one comes THEN nothing is missing, and the source is not asked again.
func TestAQuarterHourDownloadsAFeedWithoutItsDownload(t *testing.T) {
	t.Parallel()
	for kept, keep := range scheduledOrKept {
		for when, in := range quarterHours {
			t.Run(kept+", "+when, func(t *testing.T) {
				t.Parallel()
				f, hits, _ := keptFixture(t, keep)
				if DownloadMissing(f.input(in)) {
					t.Error("a download is missing before it was lost")
				}
				f.lost(t)
				if !DownloadMissing(f.input(in)) {
					t.Error("no download is missing")
				}
				for range 2 {
					if plan, _ := f.update(t, in); hits.Load() != 1 || len(plan.PendingFeeds) != 0 {
						t.Fatalf("expected one request and nothing pending, actual %d and %q", hits.Load(), plan.PendingFeeds)
					}
					f.wantList(t, when, "5.6.7.8\n")
					if DownloadMissing(f.input(in)) {
						t.Error("the download is still missing")
					}
				}
			})
		}
	}
}

// Scenario Outline: a feed without its saved download that no quarter hour can or may download
// GIVEN such a feed THEN no download is missing for the scheduler
// WHEN a quarter hour comes THEN no Update asks a source for it.
func TestAQuarterHourLeavesAFeedItCannotDownload(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		set func(f *fixture)
		in  func(in Input) Input
	}{
		"a disabled feed":              {set: func(f *fixture) { f.row()["state"] = "disabled" }},
		"a disabled group":             {set: func(f *fixture) { f.group["action"] = "Disabled" }},
		"a name that is no word":       {set: func(f *fixture) { f.row()["header"] = "A/B" }},
		"a source that is refused":     {set: func(f *fixture) { f.row()["format"], f.row()["url"] = "geoip", "../x" }},
		"an AS number that is refused": {set: func(f *fixture) { f.row()["format"], f.row()["url"] = "asn", "AS-1" }},
		"no program to download with":  {set: func(f *fixture) { f.row()["format"], f.row()["url"] = "rsync", "rsync://192.0.2.1/x" }},
		"a resolved feed on Hold":      {set: func(f *fixture) { f.row()["format"], f.row()["url"], f.row()["state"] = "asn", "AS64500", "hold" }},
		"past the retry cap": {in: func(in Input) Input {
			in.SkipFeed, in.Failures = 2, map[string]int{"A_v4": 2}
			return in
		}},
		"country data past the retry cap": {set: func(f *fixture) { f.row()["format"], f.row()["url"] = "geoip", "NL"; f.stage.Paths.GeoIPDir = f.dir },
			in: func(in Input) Input {
				in.SkipFeed, in.Failures = 2, map[string]int{"A_v4": 2}
				return in
			}},
		"its last download made no list": {in: func(in Input) Input {
			in.Unmade = []string{"ipv4:A_v4"}
			return in
		}},
	} {
		for kept, keep := range scheduledOrKept {
			for when, in := range quarterHours {
				if in.Feeds != nil {
					continue // it always walks
				}
				f, hits, _ := keptFixture(t, keep)
				f.lost(t)
				if tc.set != nil {
					tc.set(f)
				}
				if tc.in != nil {
					in = tc.in(in)
				}
				if DownloadMissing(f.input(in)) {
					t.Errorf("%s, %s: a download is missing", name, kept)
				}
				if plan, _ := f.update(t, in); plan.Decision != Nothing || len(plan.Items) != 0 || hits.Load() != 0 {
					t.Errorf("%s, %s, %s: expected no work, actual %+v after %d requests", name, kept, when, plan.Items, hits.Load())
				}
			}
		}
	}
}

// Scenario: the credential set of such a feed has no value
// THEN no download is missing until the set has the value.
func TestAMissingDownloadWaitsForItsCredential(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]bool{"": false, "secret": true} {
		f, _, _ := keptFixture(t, func(*fixture) {})
		f.lost(t)
		if got := DownloadMissing(f.withSet(Input{Trigger: "retry"}, value)); got != want {
			t.Errorf("the value %q: a download is missing: %v, want %v", value, got, want)
		}
	}
}

// Scenario: such a feed is due though its last download made no list
// WHEN the scheduled Update that names it runs THEN it asks the source: only the quarter hours in between leave it.
func TestADueFeedIsDownloadedThoughItsLastDownloadMadeNoList(t *testing.T) {
	t.Parallel()
	f, hits, _ := keptFixture(t, func(*fixture) {})
	f.lost(t)
	f.update(t, Input{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}, Unmade: []string{"ipv4:A_v4"}})
	if hits.Load() != 1 {
		t.Errorf("expected one request, actual %d", hits.Load())
	}
}

// Scenario: such a feed has a fail marker, and its credential set no value
// THEN asking whether a download is missing changes nothing in the feed folder.
func TestAskingForAMissingDownloadWritesNothing(t *testing.T) {
	t.Parallel()
	f, _, _ := keptFixture(t, func(*fixture) {})
	f.lost(t)
	writeFile(t, f.path(".fail"), "")
	names := func() (out string) {
		entries, err := os.ReadDir(f.dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			out += e.Name() + " "
		}
		return out
	}
	before := names()
	DownloadMissing(f.withSet(Input{Trigger: "retry"}, "")) // the work list removes such a feed's fail marker
	if after := names(); after != before {
		t.Errorf("the folder holds %q, want %q", after, before)
	}
}

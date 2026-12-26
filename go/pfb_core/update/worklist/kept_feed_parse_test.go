package worklist

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

// Scenario Outline: a forced parse goes with a forced download of the scheduled feeds, and takes the feeds that download leaves out (issue
// #5857)
// GIVEN a feed set to Never or on Hold that has its list, whose saved download holds more than the list
// WHEN a forced parse runs, alone or with a forced download of the scheduled feeds, in one scope or both
// THEN the feed is parsed again from its saved download, the source is not asked, and no fail marker is left, which would ask for a retry.
func TestAForcedParseTakesAKeptFeedWhateverIsDownloaded(t *testing.T) {
	t.Parallel()
	for name, keep := range keptBy {
		for _, force := range []string{"parse", "both"} {
			for _, scope := range []string{"ip", "both"} {
				t.Run(name+", "+force+", "+scope, func(t *testing.T) {
					t.Parallel()
					f, hits, _ := keptFixture(t, keep)
					writeFile(t, f.path(".orig"), "1.2.3.4\n9.9.9.9\n")
					if force == "both" { // a Reload leaves the marker, as before
						writeFile(t, f.path(".fail"), "")
					}
					_, results := f.update(t, Input{Trigger: "manual", Scope: scope, Force: force})
					if len(results) != 1 || results[0].Disposition != "reparsed" || hits.Load() != 0 {
						t.Errorf("expected the feed parsed again without a request, actual %+v after %d", results, hits.Load())
					}
					f.wantList(t, force, "1.2.3.4\n9.9.9.9\n")
					if present(f.path(".fail")) {
						t.Error("expected no fail marker, actual one")
					}
				})
			}
		}
	}
}

// Scenario Outline: a feed of a list set to Never that has no list yet is fetched once by every Update of its scope alone that forces something, and
// not again once it has it (issue #5857).
func TestAOneScopeForceFetchesANeverListsNewFeedOnce(t *testing.T) {
	t.Parallel()
	for _, force := range []string{"download", "parse", "both"} {
		f, hits, _ := keptFixture(t, keptBy["Never"])
		for _, suffix := range []string{".orig", ".parsed.ip"} {
			if err := os.Remove(f.path(suffix)); err != nil {
				t.Fatal(err)
			}
		}
		for _, when := range []string{"without its list", "with it"} {
			if f.update(t, Input{Trigger: "manual", Scope: "ip", Force: force}); hits.Load() != 1 {
				t.Errorf("force %s, %s: expected one request, actual %d", force, when, hits.Load())
			}
			f.wantList(t, force+", "+when, "5.6.7.8\n")
		}
	}
}

// Scenario Outline: a Custom List with Enable Domain/AS in a list set to Never is resolved once (issue #5857)
// GIVEN such a list that an Update resolved, whose domain has a new answer
// WHEN any Update but a forced download of all feeds runs THEN the first answer stays and nothing is looked up;
// WHEN its text changes, or it was a typed list for a while THEN the next Update that is no Reload resolves it, once;
// WHEN a forced download of all feeds runs THEN it is resolved again.
func TestAResolvedCustomListOfANeverListIsResolvedOnce(t *testing.T) {
	t.Parallel()
	settling := map[string]Input{"a plain Update": {Trigger: "manual", Scope: "ip", Force: "none"}, "an apply": {Trigger: "apply"},
		"scheduled feeds": {Trigger: "manual", Scope: "ip", Force: "download"}, "and parse": {Trigger: "manual", Scope: "ip", Force: "both"}}
	for when, settle := range settling {
		t.Run(when, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, "http://192.0.2.1/list")
			f.group["updateFrequency"], f.group["whoisConvert"], f.group["customList"] = "Never", true, "host.example\n"
			f.group["entries"] = []any{}
			asked, answer := 0, "203.0.113.1"
			f.stage.Fetcher.Lookup = func(context.Context, string, string) ([]netip.Addr, error) {
				asked++
				return []netip.Addr{netip.MustParseAddr(answer)}, nil
			}
			run := func(what string, in Input, lookups int, want string) {
				t.Helper()
				asked = 0
				f.update(t, in)
				got, err := os.ReadFile(filepath.Join(f.dir, "G4_custom_v4.parsed.ip"))
				if err != nil || string(got) != want+"\n" || asked != lookups {
					t.Errorf("%s: expected %q after %d lookups, actual %q (%v) after %d", what, want, lookups, got, err, asked)
				}
			}
			run("the first Update", settle, 1, "203.0.113.1")
			answer = "203.0.113.2"
			for name, in := range quiet {
				run(name, in, 0, "203.0.113.1")
			}
			f.group["customList"] = "other.example\n"
			run("a changed text, a Reload", Input{Trigger: "manual", Scope: "ip", Force: "parse"}, 0, "203.0.113.1")
			run("a changed text", settle, 1, "203.0.113.2")
			run("again", settle, 0, "203.0.113.2")

			f.group["customList"], f.group["whoisConvert"] = "198.51.100.7\n", false
			run("typed", settle, 0, "198.51.100.7")
			f.group["whoisConvert"] = true
			run("Domain/AS for the same text", settle, 1, "203.0.113.2")
			f.group["whoisConvert"] = false
			run("typed, the same text", settle, 0, "198.51.100.7")
			f.group["customList"], f.group["whoisConvert"] = "other.example\n", true
			run("Domain/AS again", settle, 1, "203.0.113.2")

			answer = "203.0.113.3"
			run("a forced download of all feeds", allFeeds("ip", "download"), 1, "203.0.113.3")
			run("and an Update after it", settle, 0, "203.0.113.3")
		})
	}
}

// WHEN a list that has a schedule has such a Custom List THEN a plain Update resolves it again, as before.
func TestAResolvedCustomListOfAScheduledListIsResolvedEachUpdate(t *testing.T) {
	t.Parallel()
	f := newFixture(t, "http://192.0.2.1/list")
	f.group["whoisConvert"], f.group["customList"], f.group["entries"] = true, "host.example\n", []any{}
	asked := 0
	f.stage.Fetcher.Lookup = func(context.Context, string, string) ([]netip.Addr, error) {
		asked++
		return []netip.Addr{netip.MustParseAddr("203.0.113.1")}, nil
	}
	for range 2 {
		f.update(t, Input{Trigger: "manual", Scope: "ip", Force: "none"})
	}
	if asked != 2 {
		t.Errorf("expected 2 lookups, actual %d", asked)
	}
}

// Scenario: an apply that failed left a country feed of a list set to Never pending, and the marker of the new country data is gone (issue #5857)
// WHEN any Update that builds pending feeds runs THEN the feed is built from the country data: it makes no request.
func TestAPendingCountryFeedOfANeverListIsBuilt(t *testing.T) {
	t.Parallel()
	for _, in := range []Input{{Trigger: "manual", Scope: "ip", Force: "none"}, {Trigger: "apply"}} {
		f := newFixture(t, "NL")
		f.group["updateFrequency"], f.row()["format"] = "Never", "geoip"
		f.stage.Paths.GeoIPDir = f.dir
		f.stage.Fetcher.Policy.LocalDirs = append(f.stage.Fetcher.Policy.LocalDirs, f.dir)
		writeFile(t, filepath.Join(f.dir, "NL_v4.txt"), "5.6.7.8\n")
		in.PendingFeeds = []string{"ipv4:A_v4"}
		plan, results := f.update(t, in)
		if len(results) != 1 || results[0].Disposition != "changed" || len(plan.PendingFeeds) != 0 {
			t.Errorf("%s: expected the feed built and not pending, actual %+v, pending %q", in.Trigger, results, plan.PendingFeeds)
		}
		f.wantList(t, in.Trigger, "5.6.7.8\n")
	}
}

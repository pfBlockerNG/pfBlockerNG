package worklist

import (
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedstage"
)

// keptBy are the two settings under which a feed is downloaded once: its list's Update Frequency and its own state.
var keptBy = map[string]func(f *fixture){
	"Never": func(f *fixture) { f.group["updateFrequency"] = "Never" },
	"Hold":  func(f *fixture) { f.row()["state"] = "hold" },
}

// keptFixture is a fixture whose feed has its list and is set as keep says, and whose server counts the requests it gets. The server
// answers with "5.6.7.8", or with an error once down is set.
func keptFixture(t *testing.T, keep func(f *fixture)) (f *fixture, hits *atomic.Int32, down *atomic.Bool) {
	t.Helper()
	hits, down = new(atomic.Int32), new(atomic.Bool)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		if down.Load() {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte("5.6.7.8\n"))
	}))
	t.Cleanup(srv.Close)
	f = newFixture(t, remoteURL(srv)+"/list")
	keep(f)
	return f, hits, down
}

// update builds the plan of in and runs every item of it, as the Update does.
func (f *fixture) update(t *testing.T, in Input) (Plan, []feedstage.Result) {
	t.Helper()
	plan := build(t, f.input(in))
	var results []feedstage.Result
	for _, item := range plan.Items {
		if item.Stopped == "" {
			results = append(results, f.stage.Run(t.Context(), item.Feed, item.Change))
		}
	}
	return plan, results
}

func (f *fixture) wantList(t *testing.T, when, want string) {
	t.Helper()
	if got, err := os.ReadFile(f.path(".parsed.ip")); err != nil || string(got) != want {
		t.Errorf("%s: expected the list %q, actual %q (%v)", when, want, got, err)
	}
}

// allFeeds is the one Update that fetches such a feed again: a forced download of all feeds (issue #5857), force download or both.
func allFeeds(scope, force string) Input {
	return Input{Trigger: "manual", Scope: scope, Force: force, AllFeeds: true}
}

// quiet are the other Updates, a forced download of the scheduled feeds included.
var quiet = map[string]Input{
	"a scheduled check": {Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}},
	"a retry":           {Trigger: "retry"},
	"an apply":          {Trigger: "apply"},
	"a plain Update":    {Trigger: "manual", Scope: "both", Force: "none"},
	"a Reload":          {Trigger: "manual", Scope: "both", Force: "parse"},
	"scheduled feeds":   {Trigger: "manual", Scope: "both", Force: "download"},
	"and parse":         {Trigger: "manual", Scope: "both", Force: "both"},
	"and parse, IP":     {Trigger: "manual", Scope: "ip", Force: "both"},
}

// Scenario Outline: only a forced download of all feeds fetches a feed set to Never or on Hold again (issue #5857)
// GIVEN such a feed that has its list, whose source changed
// WHEN any other Update runs THEN the source is not asked and the list stays;
// WHEN a forced download of all feeds runs THEN the new list is there.
func TestOnlyForcingAllFeedsFetchesAKeptFeed(t *testing.T) {
	t.Parallel()
	for name, keep := range keptBy {
		for _, force := range []string{"download", "both"} {
			t.Run(name+", "+force, func(t *testing.T) {
				t.Parallel()
				f, hits, _ := keptFixture(t, keep)
				for when, in := range quiet {
					f.update(t, in)
					if hits.Load() != 0 {
						t.Fatalf("%s: expected no request, actual %d", when, hits.Load())
					}
					f.wantList(t, when, "1.2.3.4\n")
				}
				if _, results := f.update(t, allFeeds("ip", force)); len(results) != 1 || results[0].Disposition != "changed" {
					t.Errorf("expected the feed downloaded, actual %+v", results)
				}
				f.wantList(t, "the forced download of all feeds", "5.6.7.8\n")
			})
		}
	}
}

// Scenario Outline: a forced download of all feeds that fails for such a feed starts no retry (issue #5857)
// GIVEN a feed set to Never or on Hold that has its list, and a server that is down
// WHEN a forced download of all feeds runs THEN the feed fails, keeps its list and leaves no fail marker, which would ask for a retry each quarter hour;
// WHEN any other Update follows THEN the source is not asked again.
func TestAFailedRedownloadOfAKeptFeedStartsNoRetry(t *testing.T) {
	t.Parallel()
	for name, keep := range keptBy {
		for _, force := range []string{"download", "both"} {
			t.Run(name+", "+force, func(t *testing.T) {
				t.Parallel()
				f, hits, down := keptFixture(t, keep)
				down.Store(true)
				plan, results := f.update(t, allFeeds("ip", force))
				if len(results) != 1 || results[0].Disposition != "failed" || hits.Load() == 0 {
					t.Fatalf("expected a failed download, actual %+v after %d requests", results, hits.Load())
				}
				f.wantList(t, "the failed download", "1.2.3.4\n")
				if present(f.path(".fail")) || len(plan.PendingFeeds) != 0 {
					t.Errorf("expected no fail marker and nothing pending, actual marker %v, pending %q", present(f.path(".fail")), plan.PendingFeeds)
				}
				if due := build(t, f.input(Input{Trigger: "scheduled"})); due.Decision != Nothing {
					t.Errorf("expected nothing due, actual %+v", due)
				}
				asked := hits.Load()
				for when, in := range quiet {
					f.update(t, in)
					if hits.Load() != asked {
						t.Fatalf("%s: expected no request, actual %d", when, hits.Load()-asked)
					}
				}
				f.wantList(t, "the later Updates", "1.2.3.4\n")
			})
		}
	}
}

// WHEN a forced download of all feeds fails for such a feed and it has no list yet THEN its fail marker stands, as for every feed: it is still to be
// downloaded once.
func TestAFailedRedownloadOfAFeedWithoutAListLeavesItsMarker(t *testing.T) {
	t.Parallel()
	for name, keep := range keptBy {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, _, down := keptFixture(t, keep)
			down.Store(true)
			for _, suffix := range []string{".orig", ".orig.xxhash128", ".parsed.ip"} {
				if err := os.Remove(f.path(suffix)); err != nil {
					t.Fatal(err)
				}
			}
			if _, results := f.update(t, allFeeds("ip", "download")); len(results) != 1 || results[0].Disposition != "failed" {
				t.Fatalf("expected a failed download, actual %+v", results)
			}
			if !present(f.path(".fail")) {
				t.Error("expected the fail marker, actual none")
			}
		})
	}
}

// Scenario Outline: what an earlier Update left does not download such a feed again (issue #5857)
// GIVEN a feed set to Never or on Hold that has its list, and is pending after an apply that failed, or has the fail marker of a time when
// it was checked
// WHEN any Update but a forced download of all feeds runs THEN the source is not asked, and the feed is not left pending.
func TestLeftoversOfAnEarlierUpdateDoNotDownloadAKeptFeed(t *testing.T) {
	t.Parallel()
	for name, keep := range keptBy {
		for when, in := range quiet {
			for _, left := range []string{"pending", "marker"} {
				t.Run(name+", "+when+", "+left, func(t *testing.T) {
					t.Parallel()
					in := in // the subtests of one Update run side by side
					f, hits, _ := keptFixture(t, keep)
					if left == "pending" {
						in.PendingFeeds = []string{"ipv4:A_v4"}
					} else {
						writeFile(t, f.path(".fail"), "")
					}
					plan, _ := f.update(t, in)
					if hits.Load() != 0 {
						t.Errorf("expected no request, actual %d", hits.Load())
					}
					if in.Force != "parse" && len(plan.PendingFeeds) != 0 {
						t.Errorf("expected nothing pending, actual %q", plan.PendingFeeds)
					}
					f.wantList(t, when, "1.2.3.4\n")
					if in.Trigger == "manual" && in.Force == "none" && present(f.path(".fail")) {
						t.Error("expected the fail marker gone, by which the group's page shows a failed download")
					}
				})
			}
		}
	}
}

// Scenario Outline: a forced download of all feeds takes such a feed of every kind of its scope, but not a disabled one, and no other Update
// asks its server (issue #5857).
func TestForcingAllFeedsTakesKeptFeedsOfEveryKind(t *testing.T) {
	t.Parallel()
	for name, keep := range keptBy {
		for _, c := range []struct{ kind, format, source, action string }{
			{"ipv4", "auto", "", "Deny_Inbound"}, {"ipv6", "auto", "", "Deny_Inbound"}, {"dnsbl", "auto", "", "unbound"}, {"ipv4", "whois", "feed.example", "Deny_Inbound"},
			{"ipv6", "asn", "AS64500 Example", "Deny_Inbound"}, {"ipv4", "geoip", "NL", "Deny_Inbound"},
		} {
			t.Run(name+", "+c.kind+" "+c.format, func(t *testing.T) {
				t.Parallel()
				f, hits, _ := keptFixture(t, keep)
				if c.source != "" {
					f.setURL(c.source)
				}
				f.group["action"], f.row()["format"] = c.action, c.format
				if c.format == "geoip" {
					f.country(c.source)
				}
				feed := "A" + suffix(c.kind)
				writeFile(t, filepath.Join(f.dir, feed+".orig"), "1.2.3.4\n")
				for _, list := range listNames(c.kind, feed) {
					writeFile(t, filepath.Join(f.dir, list), "")
				}
				plan := func(in Input) []Item {
					in = f.input(in)
					own := in.Settings["feeds/ipv4"]
					in.Settings["feeds/ipv4"] = map[string]any{"groups": []any{}}
					in.Settings["feeds/"+c.kind] = own
					in.Stages = map[string]*feedstage.Stage{c.kind: f.stage}
					return build(t, in).Items
				}
				run := func(force, scope string) (ids []string) {
					for _, item := range plan(allFeeds(scope, force)) {
						ids = append(ids, item.Feed.ID+" "+item.Change.Force+item.Stopped)
					}
					return ids
				}
				own, other := "ip", "dnsbl"
				if c.kind == "dnsbl" {
					own, other = other, own
				}
				if c.source == "" { // the others ask no server
					others := maps.Clone(quiet)
					others["a scheduled check"] = Input{Trigger: "scheduled", Feeds: []string{c.kind + ":" + feed}}
					for _, force := range []string{"none", "parse", "download", "both"} {
						others["its scope alone, "+force] = Input{Trigger: "manual", Scope: own, Force: force}
					}
					for when, in := range others {
						for _, item := range plan(in) {
							if r := f.stage.Run(t.Context(), item.Feed, item.Change); r.Disposition == "failed" || hits.Load() != 0 {
								t.Errorf("%s: expected no request and no failure, actual %d and %+v", when, hits.Load(), r)
							}
						}
					}
				}
				for _, force := range []string{"download", "both"} {
					want := []string{c.kind + ":" + feed + " " + force}
					for _, scope := range []string{own, "both"} {
						if got := run(force, scope); !slices.Equal(got, want) {
							t.Errorf("force %s, scope %s: expected %q, actual %q", force, scope, want, got)
						}
					}
					if got := run(force, other); len(got) != 0 {
						t.Errorf("force %s, scope %s: expected nothing, actual %q", force, other, got)
					}
				}
				f.group["action"] = "Disabled"
				if got := run("download", own); len(got) != 0 {
					t.Errorf("a disabled list: expected nothing, actual %q", got)
				}
				f.group["action"], f.row()["state"] = c.action, "disabled"
				if got := run("download", own); len(got) != 0 {
					t.Errorf("a disabled feed: expected nothing, actual %q", got)
				}
			})
		}
	}
}

// WHEN a forced download of all feeds comes to such a feed whose credential has no value THEN it is reported without a request, and does not wait: the
// value filled in later must not download it.
func TestForcingAllFeedsReportsAKeptFeedsMissingCredential(t *testing.T) {
	t.Parallel()
	for name, keep := range keptBy {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, hits, _ := keptFixture(t, keep)
			plan := build(t, f.withSet(allFeeds("ip", "download"), ""))
			if item := onlyItem(t, plan); item.Stopped != "credential_missing" || hits.Load() != 0 {
				t.Errorf("expected credential_missing and no request, actual %+v after %d", item, hits.Load())
			}
			if len(plan.PendingFeeds) != 0 {
				t.Errorf("expected nothing pending, actual %s", strings.Join(plan.PendingFeeds, ", "))
			}
		})
	}
}

// WHEN a forced download of all feeds finds such a feed unchanged THEN it is parsed again only with force both, as any feed.
func TestForcingAllFeedsParsesAnUnchangedFeedOnlyWhenAsked(t *testing.T) {
	t.Parallel()
	for name, keep := range keptBy {
		f, hits, _ := keptFixture(t, keep)
		f.update(t, allFeeds("ip", "download"))
		for force, want := range map[string]string{"download": "unchanged", "both": "changed"} {
			asked := hits.Load()
			if _, results := f.update(t, allFeeds("ip", force)); len(results) != 1 || results[0].Disposition != want || hits.Load() == asked {
				t.Errorf("%s, %s: expected a request and %q, actual %d and %+v", name, force, want, hits.Load()-asked, results)
			}
		}
	}
}

// WHEN the country data changed THEN a country feed of a list set to Never is built from it, as before: nothing is downloaded for it.
func TestACountryFeedSetToNeverFollowsNewCountryData(t *testing.T) {
	t.Parallel()
	f := newFixture(t, "NL")
	f.group["updateFrequency"] = "Never"
	f.country("NL")
	f.stage.Paths.GeoIPDir = f.dir
	in := f.input(Input{Trigger: "manual", Scope: "ip", Force: "none"})
	in.GeoIPChanged = true
	if item := onlyItem(t, build(t, in)); item.Change.Verdict != feedstage.VerdictChanged {
		t.Errorf("expected the feed built, actual %+v", item)
	}
}

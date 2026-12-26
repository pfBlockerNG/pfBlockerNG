package worklist

import (
	"context"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedstage"
)

// Issue #6055: a feed set to Never or on Hold whose saved download is gone behaves as one that was just added.

// lost takes the saved download of f's feed, and added its list too, as for a feed that was just added.
func (f *fixture) lost(t *testing.T) {
	t.Helper()
	for _, suffix := range []string{".orig", ".orig.xxhash128"} {
		if err := os.Remove(f.path(suffix)); err != nil {
			t.Fatal(err)
		}
	}
}

func (f *fixture) added(t *testing.T) {
	t.Helper()
	f.lost(t)
	if err := os.Remove(f.path(".parsed.ip")); err != nil {
		t.Fatal(err)
	}
}

// asks are the requests that the Update named so makes for a feed that was just added: a scheduled check names no feed of a list set to
// Never, a retry finds nothing due.
func asks(keep, when string) int32 {
	if when == "a retry" || keep == "Never" && when == "a scheduled check" {
		return 0
	}
	return 1
}

// Scenario Outline: the saved download of a feed set to Never or on Hold is gone
// GIVEN such a feed with its list, and one that was just added
// WHEN an Update runs THEN it asks the source of both alike, and the list is replaced by the new one;
// WHEN any other Update but a forced download of all feeds follows THEN neither source is asked again.
func TestAKeptFeedWithoutItsDownloadIsAsJustAdded(t *testing.T) {
	t.Parallel()
	for name, keep := range keptBy {
		for when, in := range quiet {
			t.Run(name+", "+when, func(t *testing.T) {
				t.Parallel()
				for what, take := range map[string]func(*fixture, *testing.T){"lost": (*fixture).lost, "added": (*fixture).added} {
					f, hits, _ := keptFixture(t, keep)
					take(f, t)
					want := asks(name, when)
					plan, results := f.update(t, in)
					if hits.Load() != want || len(plan.PendingFeeds) != 0 {
						t.Fatalf("%s: expected %d requests and nothing pending, actual %d, %q, %+v", what, want, hits.Load(), plan.PendingFeeds, results)
					}
					if want == 0 {
						if what == "lost" {
							f.wantList(t, when, "1.2.3.4\n")
						}
						continue
					}
					f.wantList(t, what, "5.6.7.8\n")
					for next, in := range quiet {
						if f.update(t, in); hits.Load() != want {
							t.Fatalf("%s, then %s: expected no further request, actual %d", what, next, hits.Load()-want)
						}
					}
				}
			})
		}
	}
}

// Scenario Outline: the download of such a feed fails
// GIVEN such a feed with its list, one that was just added, and a server that is down
// WHEN Updates run, one after the other THEN both are asked for equally often, the retry cap included, with the same fail marker and the same
// feeds pending, and the list stays;
// WHEN the server is back and a plain Update runs THEN the new list replaces it.
func TestAFailedDownloadOfAKeptFeedRetriesAsOneJustAdded(t *testing.T) {
	t.Parallel()
	names := make([]string, 0, len(quiet))
	for when := range quiet {
		names = append(names, when)
	}
	slices.Sort(names)
	all := allFeeds("ip", "download")
	for name, keep := range keptBy {
		for _, first := range append(names, "all feeds") {
			for _, capped := range []int{0, 1} {
				t.Run(name+", "+first+map[int]string{1: ", with a retry cap"}[capped], func(t *testing.T) {
					t.Parallel()
					type step struct {
						hits    int32
						marker  bool
						pending int
						due     bool
					}
					run := func(take func(*fixture, *testing.T), keeps bool) (steps []step) {
						f, hits, down := keptFixture(t, keep)
						take(f, t)
						down.Store(true)
						failures, pending := map[string]int{}, []string{}
						for _, when := range append([]string{first}, names...) {
							in, ok := quiet[when]
							if !ok {
								in = all
							}
							in.SkipFeed, in.Failures, in.PendingFeeds = capped, failures, pending
							plan, results := f.update(t, in)
							if failedTransfer(results) {
								failures["A_v4"]++
							}
							pending = plan.PendingFeeds
							due := build(t, f.input(Input{Trigger: "scheduled", SkipFeed: capped, Failures: failures, PendingFeeds: pending})).Decision == Now
							steps = append(steps, step{hits.Load(), present(f.path(".fail")), len(pending), due})
							if keeps {
								f.wantList(t, when, "1.2.3.4\n")
							}
						}
						down.Store(false)
						f.update(t, Input{Trigger: "manual", Scope: "both", Force: "none"})
						f.wantList(t, "the server is back", "5.6.7.8\n")
						return steps
					}
					lost, added := run((*fixture).lost, true), run((*fixture).added, false)
					if !slices.Equal(lost, added) || lost[len(lost)-1].hits == 0 {
						t.Errorf("expected as for a feed just added, with requests:\n%+v\nactual:\n%+v", added, lost)
					}
				})
			}
		}
	}
}

// failedTransfer is whether the one feed's transfer failed, which counts against the retry cap.
func failedTransfer(results []feedstage.Result) bool {
	return len(results) == 1 && results[0].Disposition == "failed" && results[0].Stage == "fetch"
}

// Scenario Outline: the retry cap counts the failed downloads of a feed that lost its saved download as those of any feed
// GIVEN such a feed with its list, a retry cap of 2 and a server that is down
// WHEN Updates run, one after the other
// THEN each asks the source, until the second failure; from then on a check of a feed on Hold asks nothing, holds it and removes its marker,
// and a manual Update, which has no cap, still asks. A feed set to Never is never checked, so its marker stays until a failure past the cap.
func TestTheRetryCapStopsTheChecksOfAFeedWithoutItsDownload(t *testing.T) {
	t.Parallel()
	type step struct {
		when     string
		requests int32
		marker   bool
		result   string
	}
	for name, steps := range map[string][]step{
		"Hold": {{"an apply", 1, true, "failed"}, {"a scheduled check", 2, true, "failed"}, {"a scheduled check", 2, false, "held"},
			{"a retry", 2, false, ""}, {"a plain Update", 3, false, "failed"}},
		"Never": {{"an apply", 1, true, "failed"}, {"a scheduled check", 1, true, ""}, {"a plain Update", 2, true, "failed"},
			{"a retry", 2, true, ""}, {"a plain Update", 3, false, "failed"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, hits, down := keptFixture(t, keptBy[name])
			f.lost(t)
			down.Store(true)
			failures := map[string]int{}
			for i, want := range steps {
				in := quiet[want.when]
				in.SkipFeed, in.Failures = 2, failures
				_, results := f.update(t, in)
				if failedTransfer(results) {
					failures["A_v4"]++
				}
				got := step{want.when, hits.Load(), present(f.path(".fail")), ""}
				if len(results) == 1 {
					got.result = results[0].Disposition
				}
				if got != want {
					t.Fatalf("Update %d: expected %+v, actual %+v", i+1, want, got)
				}
				f.wantList(t, want.when, "1.2.3.4\n")
			}
		})
	}
}

// Scenario Outline: a feed is past the retry cap (issue #6095)
// GIVEN a feed that was just added, one without its saved download, and one with both that an earlier Update left pending, and a source that
// does not answer
// WHEN an apply runs, or an Update that does what one does THEN the source is not asked; WHEN a manual Update runs THEN it is asked.
func TestNoApplyAsksASourcePastTheRetryCap(t *testing.T) {
	t.Parallel()
	updates := map[string]Input{"a plain Update": quiet["a plain Update"]}
	maps.Copy(updates, appliesToo)
	for name, take := range map[string]func(*fixture, *testing.T){"added": (*fixture).added, "lost": (*fixture).lost, "complete": func(*fixture, *testing.T) {}} {
		for when, in := range updates {
			for _, pending := range [][]string{nil, {"ipv4:A_v4"}} {
				f, hits, down := keptFixture(t, func(*fixture) {})
				take(f, t)
				down.Store(true)
				in.SkipFeed, in.Failures, in.PendingFeeds = 2, map[string]int{"A_v4": 2}, pending
				want := int32(0)
				if in.Trigger == "manual" && (name != "complete" || pending != nil) {
					want = 1
				}
				if f.update(t, in); hits.Load() != want {
					t.Errorf("%s, %s, pending %q: %d requests, want %d", name, when, pending, hits.Load(), want)
				}
			}
		}
	}
}

// WHEN an Extra changed, and a scheduled Update or a retry passes over every feed THEN it does not ask a source past the retry cap either.
func TestThePassOfAChangedExtraAsksNoSourcePastTheRetryCap(t *testing.T) {
	t.Parallel()
	for kept, keep := range scheduledOrKept {
		for name, take := range map[string]func(*fixture, *testing.T){"added": (*fixture).added, "lost": (*fixture).lost,
			"without its list": func(f *fixture, t *testing.T) {
				if err := os.Remove(f.path(".parsed.ip")); err != nil {
					t.Fatal(err)
				}
			}} {
			for _, trigger := range []string{"scheduled", "retry"} {
				for limit, want := range map[int]int32{2: 0, 3: 1} {
					f, hits, down := keptFixture(t, keep)
					take(f, t)
					down.Store(true)
					f.update(t, Input{Trigger: trigger, ExtrasChanged: true, SkipFeed: limit, Failures: map[string]int{"A_v4": 2}})
					if kept == "Hold" && name == "without its list" {
						want = 0 // it is parsed from its saved download
					}
					if hits.Load() != want {
						t.Errorf("%s, %s, %s, a limit of %d: %d requests, want %d", kept, name, trigger, limit, hits.Load(), want)
					}
				}
			}
		}
	}
}

// Scenario Outline: such a feed has a credential set without a value
// WHEN an Update runs THEN no source is asked, and the feed is stopped, or left out, and waits, or does not, as one that was just added: an
// apply without an earlier pending mark leaves both out, with nothing pending.
func TestAKeptFeedWithoutItsDownloadWaitsForItsCredential(t *testing.T) {
	t.Parallel()
	for name, keep := range keptBy {
		for when, in := range quiet {
			t.Run(name+", "+when, func(t *testing.T) {
				t.Parallel()
				plan := func(take func(*fixture, *testing.T)) (stopped string, pending []string) {
					f, hits, _ := keptFixture(t, keep)
					take(f, t)
					plan := build(t, f.withSet(in, ""))
					for _, item := range plan.Items {
						stopped += item.Stopped
						if item.Stopped == "" {
							t.Errorf("expected no run, actual %+v", item)
						}
					}
					if hits.Load() != 0 {
						t.Errorf("expected no request, actual %d", hits.Load())
					}
					return stopped, plan.PendingFeeds
				}
				lost, waits := plan((*fixture).lost)
				added, want := plan((*fixture).added)
				if lost != added || !slices.Equal(waits, want) || when == "a plain Update" && lost != "credential_missing" {
					t.Errorf("expected %q and %q pending, as for a feed just added, actual %q and %q", added, want, lost, waits)
				}
			})
		}
	}
}

// WHEN a list script is selected together with the loss of the saved download THEN an apply downloads the feed and the script makes its
// list; WHEN another script is selected and a setting that the parse reads changes THEN the next apply parses the download with both, without a
// request (issues #5909, #6055, #6095).
func TestAKeptFeedFollowsItsSettingsAfterItsDownloadWasLost(t *testing.T) {
	t.Parallel()
	for name, keep := range keptBy {
		f, requests := madeFixture(t, keep)
		f.reload(t)
		f.lost(t)
		f.script("preScript", "ip_pre_a.star")
		f.update(t, Input{Trigger: "apply"})
		if requests() != 1 {
			t.Errorf("%s: expected one request, actual %d", name, requests())
		}
		f.wantList(t, name+", the first apply", "7.7.7.1\n")
		f.script("preScript", "ip_pre_b.star")
		f.stage.Config.Suppression = false
		if f.update(t, Input{Trigger: "apply"}); requests() != 1 {
			t.Errorf("%s: expected no further request, actual %d", name, requests()-1)
		}
		f.wantList(t, name+", the second apply", "7.7.7.2\n")
	}
}

// Scenario Outline: a feed that is made from an answer has its own rule
// GIVEN a whois or asn feed set to Never or on Hold, or a Custom List with Enable Domain/AS of a list set to Never, with its list and
// without a saved download
// WHEN any Update but a forced download of all feeds runs THEN nothing is asked and the list stays.
func TestAResolvedFeedWithoutASavedCopyStaysAsItIs(t *testing.T) {
	t.Parallel()
	for name, keep := range keptBy {
		for format, source := range map[string]string{"whois": "feed.example", "asn": "AS64500 Example"} {
			for when, in := range quiet {
				t.Run(name+", "+format+", "+when, func(t *testing.T) {
					t.Parallel()
					f, _, _ := keptFixture(t, keep)
					f.setURL(source)
					f.row()["format"] = format
					looked := f.countLookups(t)
					f.lost(t)
					for range 2 {
						if _, results := f.update(t, in); looked.Load() != 0 || slices.ContainsFunc(results, func(r feedstage.Result) bool { return r.Disposition != "held" }) {
							t.Errorf("expected the feed held, actual %+v after %d lookups", results, looked.Load())
						}
					}
					f.wantList(t, when, "1.2.3.4\n")
				})
			}
		}
	}
}

func TestAResolvedCustomListWithoutASavedCopyIsNotResolvedAgain(t *testing.T) {
	t.Parallel()
	for when, in := range quiet {
		t.Run(when, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, "http://192.0.2.1/list")
			f.group["updateFrequency"], f.group["whoisConvert"], f.group["customList"], f.group["feeds"] = "Never", true, "host.example\n", []any{}
			looked := f.countLookups(t)
			f.update(t, Input{Trigger: "manual", Scope: "ip", Force: "none"})
			if looked.Load() != 1 {
				t.Fatalf("the first Update: expected one lookup, actual %d", looked.Load())
			}
			if err := os.Remove(filepath.Join(f.dir, "G4_custom_v4.orig")); err != nil {
				t.Fatal(err)
			}
			if f.update(t, in); looked.Load() != 1 {
				t.Errorf("expected no further lookup, actual %d", looked.Load()-1)
			}
		})
	}
}

// countLookups has every name and every AS resolve, and counts the lookups of names. An AS that is read from the table changes the list.
func (f *fixture) countLookups(t *testing.T) *atomic.Int32 {
	t.Helper()
	looked := new(atomic.Int32)
	csv := filepath.Join(t.TempDir(), "asn.csv")
	writeFile(t, csv, "93.184.216.2,93.184.216.2,AS64500,Example,example.net\n")
	f.stage.Fetcher.ASNCSV = csv
	f.stage.Fetcher.Lookup = func(context.Context, string, string) ([]netip.Addr, error) {
		looked.Add(1)
		return []netip.Addr{netip.MustParseAddr("93.184.216.2")}, nil
	}
	return looked
}

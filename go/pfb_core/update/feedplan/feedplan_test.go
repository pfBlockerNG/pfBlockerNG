package feedplan

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedcred"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedrun"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
)

// world is a stage with folders of its own and a server that answers with body, or fails while down is set.
type world struct {
	*feedrun.Stage
	t        *testing.T
	body     atomic.Value
	down     atomic.Bool
	requests atomic.Int32
	url      string
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t}
	w.body.Store("198.51.100.1\n")
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		w.requests.Add(1)
		if w.down.Load() {
			http.Error(rw, "down", http.StatusBadGateway)
			return
		}
		_, _ = rw.Write([]byte(w.body.Load().(string)))
	}))
	t.Cleanup(server.Close)
	w.url = strings.Replace(server.URL, "127.0.0.1", "feed.example", 1) + "/list"
	ip, data := t.TempDir(), t.TempDir()
	w.Stage = &feedrun.Stage{Dirs: map[string]string{"ipv4": ip, "ipv6": ip, "dnsbl": t.TempDir()}, CountryDir: data, ScriptDirs: []string{t.TempDir()},
		Fetcher: &feedfetch.Fetcher{RetryDelay: time.Nanosecond, ASNDB: filepath.Join(data, "asn.mmdb"), Policy: feedfetch.Policy{LocalDirs: []string{data},
			Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
			Resolve: func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("1.1.1.1")}, nil
			}}}}
	return w
}

func (w *world) feed(name string) *feedset.List {
	return &feedset.List{Kind: "ipv4", Stem: name, Name: name, Ref: name, Origin: feedset.Download, State: "enabled", Format: "auto", Source: w.url}
}

func typed(name, text string) *feedset.List {
	return &feedset.List{Kind: "ipv4", Stem: name, Name: name, Ref: name, Origin: feedset.Typed, State: "enabled", Format: "auto", Text: text}
}

func country(code string) *feedset.List {
	return &feedset.List{Kind: "ipv4", Stem: "country-" + code, Name: code, Ref: code, Origin: feedset.Country, State: "enabled", Format: "auto"}
}

func (w *world) write(path, content string) {
	w.t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) path(l *feedset.List, suffix string) string {
	return filepath.Join(w.Dirs[l.Kind], l.Stem+suffix)
}

// made has each list downloaded and parsed.
func (w *world) made(lists ...*feedset.List) {
	w.t.Helper()
	for _, l := range lists {
		if got := w.Run(w.t.Context(), l, feedrun.Job{Ask: feedrun.Check}); got.Outcome != feedrun.Changed {
			w.t.Fatalf("the first run of %s = %+v", l.Name, got)
		}
	}
	w.requests.Store(0)
}

func input(w *world, trigger string, lists ...*feedset.List) Input {
	return Input{Trigger: trigger, Stage: w.Stage, Set: feedset.Set{Lists: lists}}
}

func build(t *testing.T, in Input) Plan {
	t.Helper()
	plan, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

// asks are the items of plan in words: "name: ask", with "+parse" and "+once" for a job that parses again and one without a retry.
func asks(plan Plan) []string {
	var out []string
	for _, i := range plan.Items {
		s := i.List.Name + ": " + map[feedrun.Ask]string{feedrun.Saved: "saved", feedrun.Check: "check", feedrun.Anew: "anew"}[i.Job.Ask]
		if i.Job.Parse {
			s += "+parse"
		}
		if i.Job.NoRetry {
			s += "+once"
		}
		out = append(out, s)
	}
	return out
}

func wantAsks(t *testing.T, what string, plan Plan, want ...string) {
	t.Helper()
	if got := asks(plan); !slices.Equal(got, want) {
		t.Errorf("%s: the Update asks %q, want %q", what, got, want)
	}
}

// Scenario: what each Update asks of lists in each state.
// Given a feed that is made, one on Hold and one that is never updated, both made, one that was just added, one whose last download failed, a
// typed source, and a country that is made and one that has no list yet, when an Update comes with nothing due, then it asks this of each.
func TestWhatAnUpdateAsksOfEachList(t *testing.T) {
	w := newWorld(t)
	made, held, never, added, failed := w.feed("made"), w.feed("held"), w.feed("never"), w.feed("added"), w.feed("failed")
	held.State, never.Never = "hold", true
	mine, nl, be := typed("mine", "203.0.113.1\n"), country("NL"), country("BE")
	w.write(filepath.Join(w.CountryDir, "NL_v4.txt"), "192.0.2.0/24\n")
	w.made(made, held, never, failed, mine, nl)
	w.write(filepath.Join(w.CountryDir, "BE_v4.txt"), "192.0.2.0/24\n")
	w.write(w.path(failed, ".fail"), "")
	lists := []*feedset.List{made, held, never, added, failed, mine, nl, be}
	for _, tc := range []struct {
		trigger, force string
		all            bool
		want           []string
	}{
		{"scheduled", "", false, []string{"added: check", "failed: check", "BE: check"}},
		{"retry", "", false, []string{"added: check", "failed: check", "BE: check"}},
		{"apply", "", false, []string{"added: check", "mine: saved", "BE: check"}},
		{"manual", "none", false, []string{"added: check", "failed: check", "mine: saved", "BE: check"}},
		{"manual", "parse", false, []string{"made: saved+parse", "held: saved+parse", "never: saved+parse", "added: check+parse", "failed: saved+parse",
			"mine: saved+parse", "NL: saved+parse", "BE: check+parse"}},
		{"manual", "download", false, []string{"made: anew", "added: anew", "failed: anew", "mine: anew", "NL: anew", "BE: anew"}},
		{"manual", "both", false, []string{"made: anew+parse", "held: saved+parse", "never: saved+parse", "added: anew+parse", "failed: anew+parse",
			"mine: anew+parse", "NL: anew+parse", "BE: anew+parse"}},
		{"manual", "download", true, []string{"made: anew", "held: anew+once", "never: anew+once", "added: anew", "failed: anew", "mine: anew", "NL: anew",
			"BE: anew"}},
	} {
		in := input(w, tc.trigger, lists...)
		in.Force, in.Scope, in.AllFeeds = tc.force, "both", tc.all
		plan := build(t, in)
		wantAsks(t, fmt.Sprintf("%s %s %v", tc.trigger, tc.force, tc.all), plan, tc.want...)
		if !plan.Run {
			t.Errorf("%s %s: the Update does not run", tc.trigger, tc.force)
		}
	}
	if w.requests.Load() != 0 {
		t.Errorf("the plans made %d requests, want none", w.requests.Load())
	}
}

// WHEN every list is made and nothing is due THEN a scheduled Update does nothing; WHEN an Extra needs it THEN it runs, and leaves them alone.
func TestAnUpdateWithNothingDueDoesNothing(t *testing.T) {
	w := newWorld(t)
	made, mine := w.feed("made"), typed("mine", "203.0.113.1\n")
	w.made(made, mine)
	in := input(w, "scheduled", made, mine)
	if plan := build(t, in); plan.Run || len(plan.Items) != 0 || Owed(in) {
		t.Errorf("the plan = %+v, owed %v; want nothing", plan, Owed(in))
	}
	in.Needed = true
	if plan := build(t, in); !plan.Run || len(plan.Items) != 0 {
		t.Errorf("the plan of a changed Extra = %+v, want it run with no list", plan)
	}
}

// Scenario: the feeds that the schedule names.
// Given feeds that are due, when a scheduled Update comes, then each is checked, but one on Hold with its copy is done as it is, and one past
// the limit of failed downloads waits for its next time; a manual Update asks the latter all the same.
func TestTheDueFeedsAreChecked(t *testing.T) {
	w := newWorld(t)
	made, held, capped, other := w.feed("made"), w.feed("held"), w.feed("capped"), w.feed("other")
	held.State = "hold"
	w.made(made, held, capped, other)
	in := input(w, "scheduled", made, held, capped, other)
	in.Due = []string{"ipv4:held", "ipv4:capped", "ipv4:made", "ipv4:gone"}
	in.SkipFeed, in.Failures = 3, map[string]int{"ipv4:capped": 3, "ipv4:other": 1}
	plan := build(t, in)
	wantAsks(t, "due", plan, "made: check")
	if !plan.Items[0].Due || len(plan.Settled) != 2 || plan.Settled["ipv4:held"] != Done || plan.Settled["ipv4:capped"] != Settled {
		t.Errorf("the plan = %+v, want the held one done and the capped one settled", plan)
	}
	in.Trigger, in.Scope, in.Force = "manual", "ip", "download"
	wantAsks(t, "manual", build(t, in), "made: anew", "capped: anew+once", "other: anew")
	in.Force = "none"
	w.write(w.path(capped, ".fail"), "")
	wantAsks(t, "manual without force", build(t, in), "capped: check+once")
}

// Scenario: a download that fails is tried again until the limit.
// Given a limit of two failed downloads a day, when a new feed's server is down, then the first failure leaves a retry for the next quarter
// hour, and the second leaves none.
func TestAFailedDownloadIsRetriedUntilTheLimit(t *testing.T) {
	w := newWorld(t)
	feed := w.feed("new")
	w.down.Store(true)
	in := input(w, "scheduled", feed)
	in.SkipFeed, in.Failures = 2, map[string]int{}
	for i, want := range []bool{true, false} {
		if !Owed(in) {
			t.Fatalf("before run %d nothing is owed", i+1)
		}
		plan := build(t, in)
		if len(plan.Items) != 1 {
			t.Fatalf("run %d: the plan = %+v", i+1, plan)
		}
		if got := w.Run(t.Context(), feed, plan.Items[0].Job); got.Outcome != feedrun.Failed || got.Stage != "fetch" {
			t.Fatalf("run %d = %+v, want a failed download", i+1, got)
		}
		in.Failures[feed.ID()]++
		if w.ToRetry(feed) != want || Owed(in) != want {
			t.Errorf("after run %d: a retry %v, owed %v; want %v", i+1, w.ToRetry(feed), Owed(in), want)
		}
	}
}

// WHEN a feed that is never updated is downloaded by force and fails THEN no quarter hour tries it again: it keeps its list.
func TestAFailedForcedDownloadOfAKeptFeedLeavesNoRetry(t *testing.T) {
	w := newWorld(t)
	feed := w.feed("never")
	feed.Never = true
	w.made(feed)
	w.down.Store(true)
	in := input(w, "manual", feed)
	in.Scope, in.Force, in.AllFeeds = "both", "download", true
	if got := w.Run(t.Context(), feed, build(t, in).Items[0].Job); got.Outcome != feedrun.Failed {
		t.Fatalf("the run = %+v, want it failed", got)
	}
	in.Trigger = "scheduled"
	if w.ToRetry(feed) || Owed(in) {
		t.Errorf("a retry %v, owed %v; want neither", w.ToRetry(feed), Owed(in))
	}
	w.write(w.path(feed, ".fail"), "") // left from when the feed had a schedule (issue #5857)
	if Owed(in) || len(build(t, in).Items) != 0 {
		t.Errorf("with the mark of an earlier failure: owed %v, the plan = %+v; want nothing", Owed(in), build(t, in))
	}
}

// Scenario: a feed whose credential has no value yet (issue #4983).
// Given a due feed without a value for its credential, when it runs, then it asks nothing, is not due again before its time, and starts no
// Update by itself; once the value is there, the next quarter hour downloads it.
func TestAFeedIsDownloadedOnceItsCredentialIsThere(t *testing.T) {
	w := newWorld(t)
	feed := w.feed("paid")
	w.made(feed)
	feed.Credential, feed.Request, feed.Missing = "set", &feedcred.Request{URL: w.url}, []string{"apikey"}
	in := input(w, "scheduled", feed)
	in.Due = []string{feed.ID()}
	item := build(t, in).Items[0]
	got := w.Run(t.Context(), feed, item.Job)
	if got.Reason != "credential_missing" || item.Outcome(got) != Settled || w.requests.Load() != 0 {
		t.Fatalf("the run = %+v with the outcome %q after %d requests", got, item.Outcome(got), w.requests.Load())
	}
	in.Due = nil
	if Owed(in) {
		t.Error("the feed starts an Update though it has no value")
	}
	feed.Missing = nil
	if wantAsks(t, "with the value", build(t, in), "paid: check"); !Owed(in) {
		t.Error("the feed starts no Update though it has its value")
	}
}

// Scenario: a setting that the parse reads changes.
// Given lists that are made, one on Hold too, when Suppression is turned on, then an apply and a manual Update parse the saved copy of each,
// and so does a scheduled one once a change waits; until then it leaves them alone.
func TestAChangedSettingIsFollowedFromTheSavedCopy(t *testing.T) {
	w := newWorld(t)
	made, held := w.feed("made"), w.feed("held")
	held.State = "hold"
	w.made(made, held)
	w.ReservedFilter = true
	for _, trigger := range []string{"apply", "manual"} {
		in := input(w, trigger, made, held)
		in.Scope, in.Force = "both", "none"
		wantAsks(t, trigger, build(t, in), "made: saved", "held: saved")
	}
	in := input(w, "manual", made, held)
	in.Scope, in.Force = "both", "download"
	wantAsks(t, "a forced download, which leaves the kept feed out", build(t, in), "made: anew", "held: saved")
	in = input(w, "scheduled", made, held)
	in.Due = []string{made.ID()}
	wantAsks(t, "a scheduled Update", build(t, in), "made: check")
	in.Follow = true
	wantAsks(t, "with a change that waits", build(t, in), "made: check", "held: saved")

	// a due feed whose source is not asked is done, or waits for its next time, though it is parsed
	in.Due, in.SkipFeed, in.Failures = []string{made.ID(), held.ID()}, 1, map[string]int{made.ID(): 1}
	plan := build(t, in)
	wantAsks(t, "due, and not asked", plan, "made: saved+once", "held: saved+once")
	if plan.Settled[made.ID()] != Settled || plan.Settled[held.ID()] != Done || plan.Items[0].Due || plan.Items[1].Due {
		t.Errorf("the plan = %+v, want the capped one settled, the held one done and neither run as due", plan)
	}
}

// Scenario: the published list of a feed is gone, and its saved copy is there.
// WHEN an apply runs THEN the list is made from the copy; WHEN nothing is due and no change waits THEN no quarter hour does.
func TestALostListIsMadeFromTheSavedCopy(t *testing.T) {
	w := newWorld(t)
	made, held := w.feed("made"), w.feed("held")
	held.State = "hold"
	w.made(made, held)
	for _, l := range []*feedset.List{made, held} {
		if err := os.Remove(w.path(l, ".parsed.ip")); err != nil {
			t.Fatal(err)
		}
	}
	wantAsks(t, "an apply", build(t, input(w, "apply", made, held)), "made: check", "held: saved")
}

// WHEN a typed source was not made yet THEN an apply makes it without a lookup of its own time, and a quarter hour does once a day.
func TestATypedSourceIsMadeOnce(t *testing.T) {
	w := newWorld(t)
	mine := typed("mine", "203.0.113.1\n")
	wantAsks(t, "an apply", build(t, input(w, "apply", mine)), "mine: saved")
	in := input(w, "scheduled", mine)
	if wantAsks(t, "a quarter hour", build(t, in), "mine: check"); !Owed(in) {
		t.Error("the source starts no Update")
	}
	if in.Unmade = []string{w.Try(mine)}; Owed(in) {
		t.Error("the source starts an Update though one of today tried it")
	}
}

// Scenario: Core's own data is new.
// Given a country and an AS number that are made, when their data is written again, then the next Update takes them anew, also after one that
// was cut off, and only once; a country that the data does not have starts no Update.
func TestNewDataReachesTheCountriesAndASNumbers(t *testing.T) {
	w := newWorld(t)
	nl, gone := country("NL"), country("XX")
	as := &feedset.List{Kind: "ipv4", Stem: "asn-AS64500", Name: "AS64500", Ref: "AS64500", Origin: feedset.ASN, State: "enabled", Format: "auto"}
	in := input(w, "scheduled", nl, as, gone)
	if Owed(in) {
		t.Error("an Update is owed though there is no data yet")
	}
	for i, data := range []string{"192.0.2.0/24\n", "192.0.2.0/25\n", "192.0.2.0/25\n"} {
		at := time.Unix(1_700_000_000+int64(i), 0)
		nlData := filepath.Join(w.CountryDir, "NL_v4.txt")
		w.write(nlData, data)
		geoiptest.WriteASN(t, w.Fetcher.ASNDB, fmt.Sprintf("198.51.100.0,198.51.100.%d,AS64500,Example\n", 255>>i))
		for _, path := range []string{nlData, w.Fetcher.ASNDB} {
			if err := os.Chtimes(path, at, at); err != nil {
				t.Fatal(err)
			}
		}
		if !Owed(in) {
			t.Errorf("data %d: no Update is owed", i)
		}
		wantAsks(t, fmt.Sprintf("data %d, an apply", i), build(t, input(w, "apply", nl, as)), "NL: check", "AS64500: check")
		in.SkipFeed, in.Failures = 1, map[string]int{nl.ID(): 1, as.ID(): 1} // the limit is one of downloads
		plan := build(t, in)
		wantAsks(t, fmt.Sprintf("data %d", i), plan, "NL: check+once", "AS64500: check+once")
		for _, item := range plan.Items {
			if got := w.Run(t.Context(), item.List, item.Job); got.Outcome == feedrun.Failed {
				t.Fatalf("data %d: the run of %s = %+v", i, item.List.Name, got)
			}
		}
		if Owed(in) {
			t.Errorf("data %d: an Update is owed though both are made", i)
		}
	}
	if err := os.Remove(w.path(nl, ".orig")); err != nil { // the saved copy is gone, as after a reboot
		t.Fatal(err)
	}
	wantAsks(t, "a country without its copy", build(t, in), "NL: check+once")
}

// WHEN a feed has no saved copy and an Update of today tried it THEN no other quarter hour does, but its own time and an apply do.
func TestAListWithoutACopyIsTriedOnceADay(t *testing.T) {
	w := newWorld(t)
	feed := w.feed("page")
	in := input(w, "scheduled", feed)
	in.Unmade, in.Follow = []string{w.Try(feed)}, true
	if Owed(in) || len(build(t, in).Items) != 0 {
		t.Errorf("owed %v, the plan = %+v; want the feed left alone", Owed(in), build(t, in))
	}
	in.Due = []string{feed.ID()}
	wantAsks(t, "due", build(t, in), "page: check")
	in.Due, in.Trigger = nil, "apply"
	wantAsks(t, "an apply", build(t, in), "page: check")
}

// GIVEN a category whose provider was never downloaded THEN no Update runs it, as the failure of the provider's download says enough; WHEN the
// provider's data is there without the category THEN it is run, which reports it.
func TestACategoryWaitsForTheFirstDataOfItsProvider(t *testing.T) {
	w := newWorld(t)
	folder := filepath.Join(w.CountryDir, "ut1")
	l := &feedset.List{Kind: "dnsbl", Stem: "category-ut1-games", Name: "UT1_games", Ref: "ut1/games", Origin: feedset.Category, State: "enabled", Format: "auto",
		Source: filepath.Join(folder, "ut1_games")}
	forced := input(w, "manual", l)
	forced.Scope, forced.Force = "both", "both"
	wantAsks(t, "an apply without data", build(t, input(w, "apply", l)))
	wantAsks(t, "a forced Update without data", build(t, forced))
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	wantAsks(t, "an apply with data that lacks it", build(t, input(w, "apply", l)), "UT1_games: check")
	wantAsks(t, "a forced Update with data that lacks it", build(t, forced), "UT1_games: anew+parse")
}

// GIVEN countries with lists WHEN the data of one is new, as after a change of the provider, and the user has all lists parsed again without a
// download THEN that one is made of the new data (issue #291), and the other is parsed from its saved copy, as is one whose updates are on hold.
func TestAForcedParseTakesTheNewDataOfACountry(t *testing.T) {
	w := newWorld(t)
	nl, de, held := country("NL"), country("DE"), country("BE")
	for _, l := range []*feedset.List{nl, de, held} {
		w.write(filepath.Join(w.CountryDir, l.Ref+"_v4.txt"), "198.51.100.0/24\n")
	}
	w.made(nl, de, held)
	held.State = "hold"
	w.write(filepath.Join(w.CountryDir, "NL_v4.txt"), "203.0.113.0/24\n203.0.114.0/24\n")
	w.write(filepath.Join(w.CountryDir, "BE_v4.txt"), "203.0.113.0/24\n203.0.114.0/24\n")
	in := input(w, "manual", nl, de, held)
	in.Scope, in.Force = "ip", "parse"
	wantAsks(t, "a forced parse", build(t, in), "NL: check+parse", "DE: saved+parse", "BE: saved+parse")
}

// GIVEN a category that an Update of today could not make WHEN its provider's archive is there since THEN the next quarter hour makes it, once.
func TestNewDataIsTriedThoughTheListFailedToday(t *testing.T) {
	w := newWorld(t)
	dir := w.CountryDir
	l := &feedset.List{Kind: "dnsbl", Stem: "category-ut1-games", Name: "UT1_games", Ref: "ut1/games", Origin: feedset.Category, State: "enabled", Format: "auto",
		Source: filepath.Join(dir, "ut1_games")}
	in := input(w, "scheduled", l)
	in.Unmade = []string{w.Try(l)}
	if Owed(in) {
		t.Fatal("a category without data is owed")
	}
	w.write(l.Source, "games.example\n")
	if !Owed(in) {
		t.Error("the category is not owed though its data is there")
	}
	wantAsks(t, "new data", build(t, in), "UT1_games: check")
	in.Unmade = []string{w.Try(l)}
	if Owed(in) {
		t.Error("the category is owed though its data was tried")
	}
	in.Follow = true
	wantAsks(t, "the data that was tried, with a change that waits", build(t, in))
}

// WHEN scheduled updates are off THEN no quarter hour downloads a feed that lacks its copy or failed; new data of a country, which asks no
// source, is taken.
func TestNoFeedIsDownloadedWithScheduledUpdatesOff(t *testing.T) {
	w := newWorld(t)
	added, failed, nl, mine := w.feed("added"), w.feed("failed"), country("NL"), typed("mine", "www.example.com\n")
	mine.Names = true // a lookup asks a server too
	w.made(failed)
	w.write(w.path(failed, ".fail"), "")
	w.write(filepath.Join(w.CountryDir, "NL_v4.txt"), "192.0.2.0/24\n")
	in := input(w, "scheduled", added, failed, nl, mine)
	in.ScheduledOff, in.Needed = true, true
	wantAsks(t, "scheduled updates off", build(t, in), "NL: check")
}

// Scenario: a scope leaves the other lists alone, and a folder that cannot be recovered is not read.
func TestAScopeAndABrokenFolderLeaveListsOut(t *testing.T) {
	w := newWorld(t)
	ip, dnsbl := w.feed("ip"), w.feed("domains")
	dnsbl.Kind = "dnsbl"
	for scope, want := range map[string][]string{"ip": {"ip: anew"}, "dnsbl": {"domains: anew"}, "both": {"ip: anew", "domains: anew"}} {
		in := input(w, "manual", ip, dnsbl)
		in.Scope, in.Force = scope, "download"
		wantAsks(t, scope, build(t, in), want...)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(w.Dirs["ipv4"], link); err != nil {
		t.Fatal(err)
	}
	w.Dirs["ipv4"] = link
	plan := build(t, input(w, "apply", ip, dnsbl))
	wantAsks(t, "a linked folder", plan, "domains: check")
	if len(plan.Stopped) != 1 || plan.Stopped[0] != ip {
		t.Errorf("stopped = %+v, want the feed of the linked folder", plan.Stopped)
	}
}

// WHEN an apply does not run a feed whose list script is gone THEN the plan names it, so that the user is told.
func TestAnApplyNamesAFeedWhoseScriptIsGone(t *testing.T) {
	w := newWorld(t)
	feed := w.feed("made")
	w.made(feed)
	feed.PostScript = "ip_post_gone.sh"
	if plan := build(t, input(w, "apply", feed)); len(plan.Items) != 0 || len(plan.Refused) != 1 {
		t.Errorf("the plan = %+v, want the feed refused and not run", plan)
	}
	in := input(w, "manual", feed)
	in.Scope, in.Force = "both", "none"
	if plan := build(t, in); len(plan.Refused) != 0 {
		t.Errorf("the plan of a manual Update = %+v, want none named: nobody applied the settings", plan)
	}
}

func TestARequestOutsideTheProtocolIsRefused(t *testing.T) {
	w := newWorld(t)
	for _, in := range []Input{{Trigger: "cron"}, {Trigger: "manual", Scope: "all", Force: "none"}, {Trigger: "manual", Scope: "ip", Force: "all"}} {
		in.Stage = w.Stage
		if _, err := Build(in); err == nil {
			t.Errorf("%+v was taken", in)
		}
	}
}

// The schedule is told that a feed is done once its source answered, and that it stays due only while its source could not be asked.
func TestTheOutcomeOfADueFeed(t *testing.T) {
	due := Item{Due: true}
	for _, tc := range []struct {
		result feedrun.Result
		want   string
	}{
		{feedrun.Result{Outcome: feedrun.Changed, Answered: true}, Done},
		{feedrun.Result{Outcome: feedrun.Failed, Stage: "parse", Reason: "no_usable_entry", Answered: true}, Done},
		{feedrun.Result{Outcome: feedrun.Failed, Stage: "fetch", Reason: "502 Bad Gateway"}, Settled}, // its mark tries it again
		{feedrun.Result{Outcome: feedrun.Changed, FailedNames: []string{"a.example"}}, Settled},
		{feedrun.Result{Outcome: feedrun.Failed, Stage: "probe", Reason: "502 Bad Gateway"}, ""},
		{feedrun.Result{Outcome: feedrun.Failed, Stage: "script", Reason: "cancelled", Answered: true}, ""},
	} {
		if got := due.Outcome(tc.result); got != tc.want {
			t.Errorf("%+v: %q, want %q", tc.result, got, tc.want)
		}
	}
	if got := (Item{}).Outcome(feedrun.Result{Answered: true}); got != "" {
		t.Errorf("a feed that was not due: %q, want none", got)
	}
}

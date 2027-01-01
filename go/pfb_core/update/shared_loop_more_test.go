package update

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
)

// The behavior of an Update with shared feeds (issue #6119) that an Update with today's settings does not have, or has of other parts.

func scheduled(due ...string) Request { return Request{Trigger: "scheduled", Feeds: due} }

// sharedFixture is a loop fixture whose feeds are shared, after one manual Update.
func sharedFixture(t *testing.T) *loopFixture {
	t.Helper()
	fx := newLoopFixture(t)
	fx.useShared(t)
	fx.mustRun(t, manual())
	return fx
}

func (fx *loopFixture) owed(t *testing.T) bool {
	t.Helper()
	state, err := loadUpdaterState(fx.state)
	if err != nil {
		t.Fatal(err)
	}
	return state.ApplyOwed
}

func (fx *loopFixture) wantMembers(t *testing.T, when, id string, want ...string) {
	t.Helper()
	if got := storeMembers(t, fx.storeOf(), id); !slices.Equal(got, want) {
		t.Errorf("%s: %s = %q, want %q", when, id, got, want)
	}
}

// Scenario Outline: an Update that was cut off is finished
// GIVEN a feed that is due and has new content
// WHEN its Update ends after the download and before its apply is done, however it ends
// THEN the next quarter hour's Update, for which a feed is due only when it was not run, publishes and applies the content, and the one after it has nothing to do.
func TestACutOffUpdateIsFinishedByTheNextQuarterHour(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, at, exit string
		due            bool // nothing was told of the feed: it is still due
	}{
		{name: "it is killed before the download", at: "ip", due: true},
		{name: "it is killed after the download", at: "recompute"},
		{name: "it is killed before its apply", at: "publish-ip"},
		{name: "its apply is deferred", exit: "75"},
		{name: "its apply fails", exit: "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := sharedFixture(t)
			if fx.owed(t) {
				t.Fatal("an Update that applied its lists owes an apply")
			}
			touch(t, filepath.Join(fx.src, "A.txt"), "93.184.216.9\n")
			due := scheduled("ipv4:" + feedID("ipv4", "A"))
			if tc.exit != "" {
				touch(t, filepath.Join(fx.applyDir, "exit"), tc.exit)
				if _, err := fx.run(t, due); err == nil {
					t.Fatal("the Update did not fail")
				}
				lose(t, filepath.Join(fx.applyDir, "exit"))
			} else {
				fx.cut(t, due, tc.at)
			}
			if !fx.owed(t) {
				t.Fatal("the apply is not owed")
			}
			runs := fx.applyRuns(t)
			next := scheduled()
			if tc.due {
				next = due
			}
			fx.mustRun(t, next)
			fx.wantMembers(t, "after the next Update", "ip-set/Abuse/ipv4", "93.184.216.9", "93.184.217.1")
			if fx.applyRuns(t) != runs+1 || fx.owed(t) {
				t.Errorf("%d applies ran, owed %t; want one, that pays the debt", fx.applyRuns(t)-runs, fx.owed(t))
			}
			fx.mustRun(t, scheduled())
			if fx.applyRuns(t) != runs+1 {
				t.Error("an Update with nothing to do applied")
			}
		})
	}
}

// cut runs req and ends it at the stage boundary at, as a kill does: nothing after it is done.
func (fx *loopFixture) cut(t *testing.T, req Request, at string) {
	t.Helper()
	u, killed := fx.updater(t, req), errors.New("killed")
	defer func() {
		u.lock.Close()
		os.Remove(fx.log.Name() + ".result")
		if got := recover(); got != killed {
			t.Fatalf("the Update was not cut off at %s: %v", at, got)
		}
	}()
	u.loop.stage = func(name string) {
		if name == at {
			u.recorded = false // a killed process does not reach finish, which would save the state
			panic(killed)
		}
	}
	err := u.run()
	t.Errorf("the Update ended by itself: %v", err)
}

// Scenario Outline: a manual Update of one scope pays for itself alone
// GIVEN an Update of the IP lists alone
// THEN it leaves no apply owed when nothing was before it, and an apply that was owed stays so: the DNSBL may have a part in it.
func TestAnUpdateOfOneScopePaysItsOwnApply(t *testing.T) {
	t.Parallel()
	fx := sharedFixture(t)
	ip := Request{Trigger: "manual", Scope: "ip", Force: "none"}
	fx.mustRun(t, ip)
	if fx.owed(t) {
		t.Error("an Update of the IP lists that applied owes an apply")
	}
	touch(t, filepath.Join(fx.src, "D.txt"), "other.example\n")
	fx.cut(t, scheduled("dnsbl:"+feedID("dnsbl", "D")), "publish-dnsbl")
	fx.mustRun(t, ip)
	if !fx.owed(t) {
		t.Error("an Update of the IP lists paid the apply that the DNSBL's owes")
	}
	fx.mustRun(t, scheduled())
	if fx.owed(t) {
		t.Error("the scheduled Update left it owed")
	}
}

// Scenario: a Custom Source with domain names follows their addresses (issue #6130)
// GIVEN a Custom Source with an address and two domain names
// WHEN it is due THEN an Update that finds the same addresses builds and applies nothing, one that finds others publishes them, and one that
// gets no answer for a name keeps its last addresses, and says so until the name answers again.
func TestADueCustomSourceFollowsItsDomainNames(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	answers := map[string]string{"one.example": "93.184.220.1", "two.example": "93.184.220.2"}
	fx.lookup = func(_ context.Context, network, host string) ([]netip.Addr, error) {
		if a := answers[host]; a != "" && network == "ip4" {
			return []netip.Addr{netip.MustParseAddr(a)}, nil
		}
		return nil, errors.New("no answer")
	}
	fx.group("ipv4")["customList"] = "93.184.219.1\none.example\ntwo.example"
	fx.group("ipv4")["feeds"] = []any{}
	fx.useShared(t)
	fx.mustRun(t, manual())
	id := "ipv4:" + feedID("ipv4", "Abuse_custom")
	set := func(when string, want ...string) {
		t.Helper()
		fx.wantMembers(t, when, "ip-set/Abuse/ipv4", want...)
	}
	set("at first", "93.184.219.1", "93.184.220.1", "93.184.220.2")
	due := func(when string, applies int) {
		t.Helper()
		runs := fx.applyRuns(t)
		res, err := fx.run(t, scheduled(id))
		if err != nil {
			t.Fatal(err)
		}
		if res.Outcomes[id] == "" {
			t.Errorf("%s: outcomes = %v, want one of %s", when, res.Outcomes, id)
		}
		if got := fx.applyRuns(t) - runs; got != applies {
			t.Errorf("%s: %d applies, want %d", when, got, applies)
		}
	}
	due("the same addresses", 0)
	wantOpen(t, fx, "the same addresses")
	answers["two.example"] = "93.184.220.3"
	due("another address", 1)
	set("another address", "93.184.219.1", "93.184.220.1", "93.184.220.3")
	answers["two.example"] = ""
	due("no answer", 0)
	set("no answer", "93.184.219.1", "93.184.220.1", "93.184.220.3")
	if got := openCodes(t, fx); !slices.Equal(got, []string{"whois_partial"}) {
		t.Errorf("no answer: open = %q", got)
	}
	answers["one.example"], answers["two.example"] = "93.184.220.4", ""
	due("no answer beside another address", 1)
	set("no answer beside another address", "93.184.219.1", "93.184.220.3", "93.184.220.4")
	answers["two.example"] = "93.184.220.3"
	due("it answers again", 0)
	wantOpen(t, fx, "it answers again")
	fx.settings["ingest"]["reservedFilter"] = false // on by default
	fx.reply(t)
	due("a changed setting", 1)
}

func openCodes(t *testing.T, fx *loopFixture) []string {
	t.Helper()
	failures, err := ReadFailures(fx.state)
	if err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for _, f := range failures {
		out = append(out, f.Code)
	}
	return out
}

// Scenario: a feed whose download fails is tried again at each quarter hour until the day's limit
// GIVEN a feed that two groups use, a limit of three failed downloads a day, and a source that is gone
// THEN each Update tries it once, its one failure names both groups, the lists of before stay in both, and after the third failure the feed
// is asked no more that day, whether its saved copy is there or not; the source is asked again the next day.
func TestAFailedDownloadIsTriedUntilTheLimit(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	next := fx.days()
	fx.settings["ingest"]["skipFeedLimit"] = 3
	fx.settings["policy/ip"]["dedup"] = false // else the addresses are the first group's alone
	fx.useShared(t)
	groups := fx.settings["feeds/ipv4"]["groups"].([]any)
	other := copied(t, groups[0].(map[string]any))
	other["name"] = "Second"
	fx.settings["feeds/ipv4"]["groups"] = append(groups, other)
	fx.reply(t)
	fx.mustRun(t, manual())
	id := "ipv4:" + feedID("ipv4", "A")
	lose(t, filepath.Join(fx.src, "A.txt"))
	res, err := fx.run(t, scheduled(id))
	if err != nil || res.Outcomes[id] != "retry-cap-reached" || slices.Contains(res.Checked, id) {
		t.Fatalf("the Update = %+v, %v; want the feed not due again and not checked", res, err)
	}
	failures, err := ReadFailures(fx.state)
	if err != nil || len(failures) != 1 || failures[0].Feed != "A" || failures[0].Group != "Abuse, Second" {
		t.Errorf("open = %+v, %v; want one of the feed A in both groups", failures, err)
	}
	for _, set := range []string{"Abuse", "Second"} {
		fx.wantMembers(t, "after a failure", "ip-set/"+set+"/ipv4", "93.184.216.1", "93.184.217.1")
	}
	for try := 2; try <= 3; try++ {
		if !fx.missing(t) {
			t.Fatalf("try %d: no download is owed", try)
		}
		fx.mustRun(t, Request{Trigger: "retry"})
	}
	if fx.missing(t) {
		t.Error("a download is owed after three failures")
	}
	fx.lose(t, "original/"+feedID("ipv4", "A")+".orig")
	if fx.missing(t) {
		t.Error("the lost copy of a feed that failed three times is owed")
	}
	next()
	touch(t, filepath.Join(fx.src, "A.txt"), "93.184.216.7\n")
	if !fx.missing(t) {
		t.Fatal("no download is owed the next day")
	}
	fx.mustRun(t, Request{Trigger: "retry"})
	fx.wantMembers(t, "the next day", "ip-set/Second/ipv4", "93.184.216.7", "93.184.217.1")
	wantOpen(t, fx, "the next day")
	if fx.missing(t) {
		t.Error("a download is still owed")
	}
}

// Scenario: a country that the data does not have is tried once for each data
// GIVEN a group with a country that the GeoIP data lacks
// THEN the first Update says so, no quarter hour tries it again.
func TestACountryWithoutDataIsTriedOnce(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	fx.days()
	fx.settings["feeds/ipv4"]["groups"].([]any)[0].(map[string]any)["feeds"] = []any{map[string]any{"header": "ZZ", "state": "enabled", "format": "geoip", "url": "ZZ"}}
	fx.settings["ingest"]["skipFeedLimit"] = 1 // of downloads, which a country is none of
	fx.useShared(t)
	fx.mustRun(t, manual())
	if got := openCodes(t, fx); !slices.Equal(got, []string{"country_not_in_data"}) {
		t.Fatalf("open = %q", got)
	}
	if fx.missing(t) {
		t.Error("the quarter hour tries it again")
	}
	data := filepath.Join(fx.geoip, "cc", "ZZ_v4.txt")
	mkdirs(t, filepath.Dir(data))
	for i, text := range []string{"# none\n", "# none yet\n"} { // data that makes no list
		touch(t, data, text)
		if !fx.missing(t) {
			t.Fatalf("data %d: it is not tried", i)
		}
		fx.mustRun(t, scheduled())
		if fx.missing(t) {
			t.Errorf("data %d: the quarter hour tries it again", i)
		}
		if tried := readUpdaterState(fx.state).Unmade; len(tried) != 1 {
			t.Errorf("data %d: tried = %q, want the last try alone", i, tried)
		}
	}
	touch(t, data, "93.184.222.1\n")
	fx.mustRun(t, scheduled())
	fx.wantMembers(t, "with data", "ip-set/Abuse/ipv4", "93.184.222.1")
	if got := openCodes(t, fx); len(got) != 0 {
		t.Errorf("open with data = %q", got)
	}
}

// Scenario: the lists of a restart come back without an answer of the source
// GIVEN lists that an Update made, the RAM disk's folders gone and no source that answers
// THEN the Update after the restart publishes the same sets, and the downloads are owed.
func TestAfterARestartTheKeptListsServeTheGroups(t *testing.T) {
	t.Parallel()
	fx := sharedFixture(t)
	want := fx.result(t)
	for _, dir := range []string{"original", "dnsbl", "deny"} {
		if err := os.RemoveAll(filepath.Join(fx.db, dir)); err != nil {
			t.Fatal(err)
		}
		mkdirs(t, filepath.Join(fx.db, dir))
	}
	for _, f := range []string{"A", "B", "D"} {
		lose(t, filepath.Join(fx.src, f+".txt"))
	}
	if !fx.missing(t) {
		t.Error("no download is owed")
	}
	fx.mustRun(t, Request{Trigger: "retry"})
	got := fx.result(t)
	for key := range got {
		if strings.HasPrefix(key, "failure ") {
			delete(got, key)
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("after the restart:\n got  %v\n want %v", got, want)
	}
	if n := len(openCodes(t, fx)); n != 3 {
		t.Errorf("%d failures are open, want one of each feed", n)
	}
}

// GIVEN a feed that names a credential set that does not exist THEN no Update asks its source, and each says what is missing.
func TestASharedFeedWithoutItsCredentialSetSaysSo(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	fx.useShared(t)
	feed := rows(fx.settings["feeds/ipv4"]["feeds"])[0]
	feed["url"], feed["credential"] = "https://example.org/{key}", "Gone"
	fx.reply(t)
	fx.mustRun(t, manual())
	failures, err := ReadFailures(fx.state)
	if err != nil || len(failures) != 1 || failures[0].Code != "credential_missing" || !strings.Contains(failures[0].Message, "the credential set Gone does not exist") {
		t.Errorf("open = %+v, %v; want the missing set", failures, err)
	}
	if fx.missing(t) {
		t.Error("the quarter hour tries it again")
	}
	fx.wantMembers(t, "without A", "ip-set/Abuse/ipv4", "93.184.217.1")
}

// GIVEN a feed whose pre-script is no list script THEN the one failure of it names the slot and the script, on each kind of Update.
func TestASharedFeedWithARefusedScriptSaysSo(t *testing.T) {
	t.Parallel()
	fx := sharedFixture(t)
	rows(fx.settings["feeds/ipv4"]["feeds"])[0]["preScript"] = "gone.sh"
	fx.reply(t)
	for _, req := range []Request{{Trigger: "apply"}, manual()} {
		fx.mustRun(t, req)
		failures, err := ReadFailures(fx.state)
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(failures, func(f Failure) bool { return f.Code == "list_script_refused" })
		if i < 0 || !reflect.DeepEqual(failures[i].Params, map[string]any{"slot": "pre", "script": "gone.sh"}) {
			t.Errorf("%s: open = %+v, want the refused script", req.Trigger, failures)
		}
	}
	fx.wantMembers(t, "with a refused script", "ip-set/Abuse/ipv4", "93.184.216.1", "93.184.217.1")
}

// GIVEN a feed whose saved copy is gone, and scheduled updates or scheduled work off
// THEN no quarter hour downloads it, an Update that an Extra starts neither.
func TestALostCopyOfASharedFeedWaitsWhileScheduledUpdatesAreOff(t *testing.T) {
	t.Parallel()
	fx := sharedFixture(t)
	copyOfA := "original/" + feedID("ipv4", "A") + ".orig"
	fx.lose(t, copyOfA)
	if !fx.missing(t) {
		t.Fatal("no download is owed")
	}
	for _, off := range []struct {
		projection, field string
		value             bool
	}{{"schedule", "scheduledUpdates", false}, {"ingest", "scheduledWorkDisabled", true}} {
		if fx.settings[off.projection] == nil {
			fx.settings[off.projection] = map[string]any{}
		}
		fx.settings[off.projection][off.field] = off.value
		fx.reply(t)
		if fx.missing(t) {
			t.Errorf("a download is owed with %s %t", off.field, off.value)
		}
		fx.mustRun(t, Request{Trigger: "retry", Extras: []string{"extra:dcc"}})
		if _, err := os.Lstat(filepath.Join(fx.db, copyOfA)); err == nil {
			t.Fatalf("the feed was downloaded with %s %t", off.field, off.value)
		}
		fx.settings[off.projection][off.field] = !off.value
	}
}

// Scenario: the upgrade downloads nothing
// GIVEN the files and the record that the version before shared feeds left of an Update, one feed on Hold, one that fails, sources that changed since, and a move that was cut off
// WHEN the settings have shared feeds, and the platform says which header has which ID, one feed having moved on to a third
// THEN the next apply serves the same lists from the copies, under the new names alone, and the failure is open since it began; and an Update
// after a restart of the box still puts those lists back.
func TestTheUpgradeKeepsWhatWasDownloaded(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	group := fx.group("ipv4")
	group["feeds"].([]any)[1].(map[string]any)["state"] = "hold"
	group["feeds"] = append(group["feeds"].([]any), map[string]any{"header": "Lost", "state": "enabled", "format": "auto", "url": "file://" + filepath.Join(fx.src, "Lost.txt")})
	fx.reply(t)
	must(t, fx, manual(), 1000, false)
	want := fx.result(t)
	for _, f := range []string{"A", "B", "D"} {
		touch(t, filepath.Join(fx.src, f+".txt"), "93.184.250.1\nchanged.example\n")
	}
	fx.asEarlier(t, map[string]string{feedID("ipv4", "A"): "A_v4", feedID("ipv4", "B"): "B_v4", feedID("ipv4", "Lost"): "Lost_v4", feedID("dnsbl", "D"): "D"})
	original := filepath.Join(fx.db, "original")
	const before = "0f5e2c1a-1111-4111-8111-111111111111"
	if err := os.Rename(filepath.Join(original, "B_v4.parsed.ip"), filepath.Join(original, feedID("ipv4", "B")+".parsed.ip")); err != nil {
		t.Fatal(err)
	}
	fx.useShared(t)
	fx.moved(t, map[string]any{"dnsbl": [][]string{{"D", feedID("dnsbl", "D")}},
		"ipv4": [][]string{{"A", before}, {"B", feedID("ipv4", "B")}, {"Lost", feedID("ipv4", "Lost")}, {before, feedID("ipv4", "A")}}})
	must(t, fx, Request{Trigger: "apply"}, 2000, false)
	if got := fx.result(t); !reflect.DeepEqual(got, want) {
		t.Errorf("after the upgrade:\n got  %v\n want %v", got, want)
	}
	failures, err := ReadFailures(fx.state)
	if err != nil || len(failures) != 1 || failures[0].Since != 1000 {
		t.Errorf("open = %+v, %v; want the one of before, since 1000", failures, err)
	}
	for _, dir := range []string{original, filepath.Join(fx.db, "dnsbl"), filepath.Join(fx.state, KeptListsDir, "ip"), filepath.Join(fx.state, KeptListsDir, "dnsbl")} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if stem, _, _ := strings.Cut(e.Name(), "."); slices.Contains([]string{"A_v4", "B_v4", "Lost_v4", "D", before}, stem) {
				t.Errorf("%s has %s", filepath.Base(dir), e.Name())
			}
		}
	}
	for _, f := range []string{"original/" + feedID("ipv4", "A"), "original/" + feedID("ipv4", "B"), "dnsbl/" + feedID("dnsbl", "D")} {
		if _, err := os.Stat(filepath.Join(fx.db, f+".orig")); err != nil {
			t.Error(err)
		}
	}
	for _, dir := range []string{original, filepath.Join(fx.db, "dnsbl"), filepath.Join(fx.db, "deny")} { // as a restart does
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
		mkdirs(t, dir)
	}
	lose(t, filepath.Join(fx.src, "A.txt"), filepath.Join(fx.src, "B.txt"), filepath.Join(fx.src, "D.txt"))
	must(t, fx, Request{Trigger: "apply"}, 3000, false)
	got := fx.result(t)
	for key := range got {
		if strings.HasPrefix(key, "failure ") {
			delete(got, key)
			delete(want, key)
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("after the restart:\n got  %v\n want %v", got, want)
	}
}

// Scenario: a box with a RAM disk restarts during the upgrade
// GIVEN the kept lists of the version before shared feeds and nothing else, as their folders are empty and their sources gone
// WHEN the settings have shared feeds THEN the first apply serves those lists.
func TestTheUpgradeTakesTheKeptListsAfterARestart(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	must(t, fx, manual(), 1000, false)
	fx.asEarlier(t, map[string]string{feedID("ipv4", "A"): "A_v4", feedID("ipv4", "B"): "B_v4", feedID("dnsbl", "D"): "D"})
	for _, dir := range []string{"original", "dnsbl", "deny"} {
		if err := os.RemoveAll(filepath.Join(fx.db, dir)); err != nil {
			t.Fatal(err)
		}
		mkdirs(t, filepath.Join(fx.db, dir))
	}
	lose(t, filepath.Join(fx.src, "A.txt"), filepath.Join(fx.src, "B.txt"), filepath.Join(fx.src, "D.txt"))
	fx.useShared(t)
	fx.moved(t, map[string]any{"dnsbl": [][]string{{"D", feedID("dnsbl", "D")}}, "ipv4": [][]string{{"A", feedID("ipv4", "A")}, {"B", feedID("ipv4", "B")}}})
	must(t, fx, Request{Trigger: "apply"}, 2000, false)
	fx.wantMembers(t, "after the restart", "ip-set/Abuse/ipv4", "93.184.216.1", "93.184.217.1")
	if got := storeMembers(t, fx.storeOf(), "dnsbl/feed-D"); !slices.Equal(got, []string{"ads.example"}) {
		t.Errorf("the DNSBL feed has %q, want its kept list", got)
	}
}

// asEarlier gives the files and the record of an Update the names of the version before shared feeds: names has that of each ID.
func (fx *loopFixture) asEarlier(t *testing.T, names map[string]string) {
	t.Helper()
	moved := 0
	for _, dir := range []string{filepath.Join(fx.db, "original"), filepath.Join(fx.db, "dnsbl"), filepath.Join(fx.state, KeptListsDir, "ip"),
		filepath.Join(fx.state, KeptListsDir, "dnsbl"), filepath.Join(fx.db, "deny")} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			stem, suffix, _ := strings.Cut(e.Name(), ".")
			name := names[stem] + "." + suffix
			if names[stem] == "" {
				if name = suffix; filepath.Base(dir) != "deny" || !strings.Contains(suffix, ".") { // <group>.<name>.txt
					continue
				}
			}
			if err := os.Rename(filepath.Join(dir, e.Name()), filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
			moved++
		}
	}
	record := filepath.Join(fx.state, updaterStateName)
	text := readOr(t, record)
	for id, name := range names {
		text = strings.ReplaceAll(text, ":"+id, ":"+name)
	}
	touch(t, record, text)
	if moved < 20 || regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-`).MatchString(text) {
		t.Fatalf("%d files have the names of before, and the record is %s", moved, text)
	}
}

// moved is reply with the feeds that have another ID than before.
func (fx *loopFixture) moved(t *testing.T, ids map[string]any) {
	t.Helper()
	fx.reply(t)
	path := filepath.Join(fx.adapterDir, "reply")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	doc["platform"].(map[string]any)["feedIds"] = ids
	if b, err = json.Marshal(doc); err != nil {
		t.Fatal(err)
	}
	touch(t, path, string(b))
}

// A list that was kept for a restart moves too, and files that the list of the new name has already are not replaced.
func TestTheFilesOfAFeedMoveOnce(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	file := func(name string) string { b, _ := os.ReadFile(filepath.Join(dir, name)); return string(b) }
	for name, text := range map[string]string{"A_v4.parsed.ip": "a", "A_v4.orig": "a", "A_v4.fail": "", "AB_v4.orig": "ab", "u.parsed.ip": "u", "x.orig": "x", "Y.orig": "y"} {
		touch(t, filepath.Join(dir, name), text)
	}
	for _, m := range [][2]string{{"A_v4", "u"}, {"Y", "x"}, {"None", "z"}} {
		if err := takeFiles(dir, m[0], m[1], os.Rename); err != nil {
			t.Fatal(err)
		}
	}
	if file("u.orig") != "a" || file("u.parsed.ip") != "u" || !exists(filepath.Join(dir, "u.fail")) || file("AB_v4.orig") != "ab" || file("x.orig") != "x" || file("Y.orig") != "y" {
		entries, _ := os.ReadDir(dir)
		t.Errorf("the folder has %v", entries)
	}
	for _, name := range []string{"v.orig", "v.zzz"} {
		touch(t, filepath.Join(dir, name), "v")
	}
	var order []string
	note := func(from, _ string) error { order = append(order, filepath.Base(from)); return nil }
	if err := takeFiles(dir, "v", "w", note); err != nil || !slices.Equal(order, []string{"v.zzz", "v.orig"}) {
		t.Errorf("the files moved as %q, %v; want the saved copy last: it says that all are there", order, err)
	}
	if err := takeFiles(filepath.Join(dir, "none"), "a", "b", os.Rename); err != nil {
		t.Errorf("a folder that is not there yet: %v", err)
	}
}

// Scenario: a variant starts with the list of the feed it was made from
// GIVEN a feed that has a list, and whose source changed since
// WHEN the group has a variant of it instead, on Hold, with another name and format
// THEN the next apply asks no source: the group has the list of before, and the variant files of its own.
func TestAVariantStartsWithTheFilesOfItsFeed(t *testing.T) {
	t.Parallel()
	fx := sharedFixture(t)
	touch(t, filepath.Join(fx.src, "A.txt"), "93.184.250.1\n")
	feeds := fx.settings["feeds/ipv4"]["feeds"].([]any)
	variant := copied(t, feeds[0].(map[string]any))
	variant["id"], variant["catalogFeed"], variant["name"], variant["state"], variant["format"] = feedID("ipv4", "variant"), feedID("ipv4", "A"), "A2", "hold", "regex"
	fx.settings["feeds/ipv4"]["feeds"] = append(feeds, variant)
	rows(fx.group("ipv4")["entries"])[0]["ref"] = variant["id"]
	fx.reply(t)
	fx.mustRun(t, Request{Trigger: "apply"})
	fx.wantMembers(t, "with the variant", "ip-set/Abuse/ipv4", "93.184.216.1", "93.184.217.1")
	if _, err := os.Stat(filepath.Join(fx.db, "original", variant["id"].(string)+".orig")); err != nil {
		t.Error(err)
	}
	wantOpen(t, fx, "with the variant")
}

// GIVEN a variant that is never updated, with another address, and the address of its feed as a mirror
// WHEN the group has it THEN its own address is downloaded: the saved copy of its feed does not stand for it (#6713).
func TestAVariantWithAnotherAddressDoesNotTakeTheCopyOfItsMirror(t *testing.T) {
	t.Parallel()
	fx := sharedFixture(t)
	feeds := fx.settings["feeds/ipv4"]["feeds"].([]any)
	variant := copied(t, feeds[0].(map[string]any))
	variant["id"], variant["catalogFeed"], variant["name"], variant["updateFrequency"] = feedID("ipv4", "variant"), feedID("ipv4", "A"), "A2", "Never"
	touch(t, filepath.Join(fx.src, "A2.txt"), "93.184.250.1\n")
	variant["mirrors"] = []any{map[string]any{"url": variant["url"]}}
	variant["url"] = strings.Replace(variant["url"].(string), "A.txt", "A2.txt", 1)
	fx.settings["feeds/ipv4"]["feeds"] = append(feeds, variant)
	rows(fx.group("ipv4")["entries"])[0]["ref"] = variant["id"]
	fx.reply(t)
	fx.mustRun(t, manual())
	fx.wantMembers(t, "with the variant", "ip-set/Abuse/ipv4", "93.184.217.1", "93.184.250.1")
}

// GIVEN files that no list has, whose name is that of a feed now THEN they are removed and no failure of that feed is open.
func TestTheRemovalOfUnknownFilesIsNoFailureOfAFeed(t *testing.T) {
	t.Parallel()
	fx := sharedFixture(t)
	left := filepath.Join(fx.db, "dnsbl", "D.parsed.ndjson")
	touch(t, left, "")
	fx.mustRun(t, manual())
	if exists(left) {
		t.Error("the files are still there: this test shows nothing")
	}
	wantOpen(t, fx, "after the removal")
}

// Scenario: PHP's saved copies of an earlier version reach the shared feeds
// GIVEN a DNSBL feed on Hold whose saved copy is still in PHP's folder, and whose source changed since
// WHEN the box goes straight to shared feeds THEN the first Update serves the copy and downloads nothing.
func TestTheUpgradeTakesPHPsCopies(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	fx.group("dnsbl")["feeds"].([]any)[0].(map[string]any)["state"] = "hold"
	touch(t, filepath.Join(fx.src, "D.txt"), "changed.example\n")
	mkdirs(t, filepath.Join(fx.db, "dnsblorig"))
	touch(t, filepath.Join(fx.db, "dnsblorig", "D.orig"), "held.example\n")
	fx.useShared(t)
	fx.moved(t, map[string]any{"dnsbl": [][]string{{"D", feedID("dnsbl", "D")}}})
	fx.mustRun(t, manual())
	if got := storeMembers(t, fx.storeOf(), "dnsbl/feed-D"); !slices.Equal(got, []string{"held.example"}) {
		t.Errorf("the feed has %q, want the copy of before", got)
	}
}

// GIVEN a Custom Source with an open failure WHEN the upgrade makes a Custom Source of it THEN the failure is that source's, open since it began.
func TestTheFailureOfACustomListMovesToItsCustomSource(t *testing.T) {
	t.Parallel()
	const id = "0f5e2c1a-1111-4111-8111-111111111111"
	for kind, header := range map[string]string{"ipv4": "G_custom", "ipv6": "G_custom", "dnsbl": "G_custom"} {
		moves := feedset.Moves(map[string][][2]string{kind: {{header, id}}}, map[string]map[string]any{"feeds/" + kind: {"feeds": []any{map[string]any{"id": id}}}})
		open := []openWork{{Work: "feed/custom:" + kind + ":G", Failure: Failure{Resource: "feed/custom:" + kind + ":G"}}, {Work: "feed/custom:" + kind + ":Other"}}
		(&sharedLists{moves: moves}).moveFailures(open)
		if want := "feed/" + kind + ":" + id; open[0].Work != want || open[0].Resource != want || open[1].Work != "feed/custom:"+kind+":Other" {
			t.Errorf("%s: open = %+v, want the first of %s", kind, open, want)
		}
	}
}

// GIVEN a variant whose files were cut off after its list and before its saved copy WHEN the next Update comes THEN it takes the rest and asks no
// source.
func TestAVariantThatWasCutOffTakesTheRestOfItsFiles(t *testing.T) {
	t.Parallel()
	fx := sharedFixture(t)
	touch(t, filepath.Join(fx.src, "A.txt"), "93.184.250.1\n")
	feeds := fx.settings["feeds/ipv4"]["feeds"].([]any)
	variant := copied(t, feeds[0].(map[string]any))
	variant["id"], variant["catalogFeed"], variant["name"], variant["state"] = feedID("ipv4", "variant"), feedID("ipv4", "A"), "A2", "hold"
	fx.settings["feeds/ipv4"]["feeds"] = append(feeds, variant)
	rows(fx.group("ipv4")["entries"])[0]["ref"] = variant["id"]
	fx.reply(t)
	original := filepath.Join(fx.db, "original")
	if err := os.Link(filepath.Join(original, feedID("ipv4", "A")+".parsed.ip"), filepath.Join(original, variant["id"].(string)+".parsed.ip")); err != nil {
		t.Fatal(err)
	}
	fx.mustRun(t, Request{Trigger: "apply"})
	fx.wantMembers(t, "with the variant", "ip-set/Abuse/ipv4", "93.184.216.1", "93.184.217.1")
}

// GIVEN a feed on Hold and one that is not WHEN the last group that uses them leaves them, and later takes them back
// THEN the one on Hold has its list of before without a download, and the other's files were removed.
func TestAFeedOnHoldKeepsItsCopyWhileNoGroupUsesIt(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	fx.useShared(t)
	for _, kind := range []string{"ipv4", "dnsbl"} {
		rows(fx.settings["feeds/"+kind]["feeds"])[0]["state"] = "hold"
	}
	fx.reply(t)
	fx.mustRun(t, manual())
	for _, f := range []string{"A", "B", "D"} {
		touch(t, filepath.Join(fx.src, f+".txt"), "93.184.250.1\nchanged.example\n")
	}
	use := func(on bool) {
		for _, kind := range []string{"ipv4", "dnsbl"} {
			for _, e := range rows(fx.group(kind)["entries"]) {
				e["enabled"] = on
			}
		}
		fx.reply(t)
		fx.mustRun(t, Request{Trigger: "apply"})
	}
	use(false)
	if exists(filepath.Join(fx.db, "original", feedID("ipv4", "B")+".orig")) {
		t.Error("the files of the feed that is not on Hold are there")
	}
	use(true)
	fx.wantMembers(t, "used again", "ip-set/Abuse/ipv4", "93.184.216.1", "93.184.250.1")
	if got := storeMembers(t, fx.storeOf(), "dnsbl/feed-D"); slices.Contains(got, "changed.example") {
		t.Errorf("the DNSBL feed on Hold was downloaded: %q", got)
	}
}

// Scenario: a parse that works closes its failure though the download fails
// GIVEN a feed whose saved copy could not be parsed again with a changed setting, as its script failed
// WHEN the script leaves the settings and the source does not answer THEN the copy is parsed, and only the failed download is open.
func TestAFollowedFeedClosesTheFailureOfItsParse(t *testing.T) {
	t.Parallel()
	fx := sharedFixture(t)
	scripts := filepath.Join(fx.root, "scripts")
	mkdirs(t, scripts)
	fx.scriptDirs = []string{scripts}
	script(t, filepath.Join(scripts, "ip_pre_x.sh"), "exit 1")
	feed := rows(fx.settings["feeds/ipv4"]["feeds"])[0]
	feed["preScript"] = "ip_pre_x.sh"
	fx.settings["ingest"]["reservedFilter"] = false // on by default
	fx.reply(t)
	fx.mustRun(t, Request{Trigger: "apply"})
	if got := openCodes(t, fx); !slices.Contains(got, "script_failed") {
		t.Fatalf("open = %q: this test shows nothing", got)
	}
	feed["preScript"] = ""
	fx.reply(t)
	lose(t, filepath.Join(fx.src, "A.txt"))
	fx.mustRun(t, scheduled("ipv4:"+feedID("ipv4", "A")))
	if got := openCodes(t, fx); len(got) != 1 || got[0] == "script_failed" {
		t.Errorf("open = %q, want the failed download alone", got)
	}
}

// GIVEN three Custom Sources, each with a name, that are due WHEN their names have other addresses
// THEN all are looked up at the same time and once, within the one minute that an Update gives them, and the Update uses those answers.
func TestTheNamesOfAllDueSourcesAreLookedUpTogether(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	hosts := []string{"one.example", "two.example", "three.example"}
	var mu sync.Mutex
	asked, last := map[string]int{}, "1"
	together := make(chan struct{})
	first := true
	fx.lookup = func(_ context.Context, network, host string) ([]netip.Addr, error) {
		mu.Lock()
		asked[host]++
		if !first && len(asked) == len(hosts) && asked[host] == 1 {
			close(together)
		}
		addr, wait := netip.MustParseAddr("93.184.220."+last), !first
		mu.Unlock()
		if wait {
			select {
			case <-together:
			case <-time.After(stuck):
				t.Errorf("%s waits for the others, which are not looked up", host)
			}
		}
		return []netip.Addr{addr}, nil
	}
	fx.useShared(t)
	var due []string
	for _, host := range hosts {
		id := feedID("ipv4", host)
		fx.settings["feeds/ipv4"]["feeds"] = append(fx.settings["feeds/ipv4"]["feeds"].([]any), map[string]any{"id": id, "name": strings.TrimSuffix(host, ".example"),
			"typed": true, "text": host, "updateFrequency": "Weekly"})
		fx.group("ipv4")["entries"] = append(fx.group("ipv4")["entries"].([]any), map[string]any{"ref": id})
		due = append(due, "ipv4:"+id)
	}
	fx.reply(t)
	fx.mustRun(t, manual())
	mu.Lock()
	clear(asked)
	first, last = false, "2"
	mu.Unlock()
	fx.mustRun(t, scheduled(due...))
	if want := map[string]int{"one.example": 1, "two.example": 1, "three.example": 1}; !maps.Equal(asked, want) {
		t.Errorf("looked up %v, want each once", asked)
	}
	fx.wantMembers(t, "after the lookup", "ip-set/Abuse/ipv4", "93.184.216.1", "93.184.217.1", "93.184.220.2")
	clear(asked)
	fx.mustRun(t, Request{Trigger: "apply"})
	if len(asked) != 0 {
		t.Errorf("an apply looked up %v, whose addresses are known", asked)
	}
}

// GIVEN a change that waits WHEN a quarter hour starts an Update for something else THEN the lists follow the change.
func TestAScheduledUpdateFollowsAChangeThatWaits(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	fx.group("ipv4")["customList"] = "93.184.219.1"
	fx.useShared(t)
	fx.mustRun(t, manual())
	rows(fx.settings["feeds/ipv4"]["feeds"])[2]["text"] = "93.184.219.2"
	fx.replyPending(t, true)
	fx.mustRun(t, scheduled("ipv4:"+feedID("ipv4", "A")))
	fx.wantMembers(t, "after the change", "ip-set/Abuse/ipv4", "93.184.216.1", "93.184.217.1", "93.184.219.2")
}

// GIVEN the run folder that a killed run of a shared DNSBL feed left WHEN the next Update comes THEN it removes it and runs.
func TestTheRunFolderOfASharedDNSBLFeedStopsNoUpdate(t *testing.T) {
	t.Parallel()
	fx := sharedFixture(t)
	left := filepath.Join(fx.db, "dnsbl", ".pfbrun-"+feedID("dnsbl", "D"))
	mkdirs(t, left)
	fx.mustRun(t, scheduled())
	fx.mustRun(t, manual())
	if exists(left) {
		t.Error("the run folder is still there")
	}
}

// GIVEN a variant on Hold that is switched off in its group WHEN the group takes it in place of its feed later THEN it has that feed's list of
// before, though the files of that feed are gone by then.
func TestAVariantOnHoldGetsItsFilesBeforeItIsUsed(t *testing.T) {
	t.Parallel()
	fx := sharedFixture(t)
	touch(t, filepath.Join(fx.src, "A.txt"), "93.184.250.1\n")
	feeds := fx.settings["feeds/ipv4"]["feeds"].([]any)
	variant := copied(t, feeds[0].(map[string]any))
	variant["id"], variant["catalogFeed"], variant["name"], variant["state"] = feedID("ipv4", "variant"), feedID("ipv4", "A"), "A2", "hold"
	fx.settings["feeds/ipv4"]["feeds"] = append(feeds, variant)
	entry := rows(fx.group("ipv4")["entries"])[0]
	entry["ref"], entry["enabled"] = variant["id"], false
	fx.reply(t)
	fx.mustRun(t, Request{Trigger: "apply"})
	entry["enabled"] = true
	fx.reply(t)
	fx.mustRun(t, Request{Trigger: "apply"})
	fx.wantMembers(t, "with the variant", "ip-set/Abuse/ipv4", "93.184.216.1", "93.184.217.1")
}

// GIVEN a variant with a source of its own, a restart, and that source gone WHEN the feed it was made from has its copy again
// THEN the variant keeps its own list and does not take that copy.
func TestAVariantWithAKeptListTakesNoFilesOfItsFeed(t *testing.T) {
	t.Parallel()
	fx := sharedFixture(t)
	touch(t, filepath.Join(fx.src, "V.txt"), "93.184.230.1\n")
	feeds := fx.settings["feeds/ipv4"]["feeds"].([]any)
	variant := copied(t, feeds[0].(map[string]any))
	variant["id"], variant["catalogFeed"], variant["name"], variant["url"] = feedID("ipv4", "variant"), feedID("ipv4", "A"), "V", "file://"+filepath.Join(fx.src, "V.txt")
	fx.settings["feeds/ipv4"]["feeds"] = append(feeds, variant)
	fx.group("ipv4")["entries"] = append(fx.group("ipv4")["entries"].([]any), map[string]any{"ref": variant["id"]})
	fx.reply(t)
	fx.mustRun(t, Request{Trigger: "manual", Scope: "both", Force: "download"})
	want := []string{"93.184.216.1", "93.184.217.1", "93.184.230.1"}
	fx.wantMembers(t, "at first", "ip-set/Abuse/ipv4", want...)
	original := filepath.Join(fx.db, "original")
	if err := os.RemoveAll(original); err != nil {
		t.Fatal(err)
	}
	lose(t, filepath.Join(fx.src, "V.txt"))
	for range 2 {
		fx.mustRun(t, manual())
	}
	fx.wantMembers(t, "after the restart", "ip-set/Abuse/ipv4", want...)
	if exists(filepath.Join(original, variant["id"].(string)+".orig")) {
		t.Error("the variant took the copy of the feed it was made from")
	}
}

// variantOf adds to the feeds of fx a variant of the IPv4 feed A, with an address of its own whose list is text, and gives it.
func (fx *loopFixture) variantOf(t *testing.T, text string, more map[string]any) map[string]any {
	t.Helper()
	touch(t, filepath.Join(fx.src, "V.txt"), text)
	feeds := fx.settings["feeds/ipv4"]["feeds"].([]any)
	variant := copied(t, feeds[0].(map[string]any))
	variant["id"], variant["catalogFeed"], variant["name"], variant["url"] = feedID("ipv4", "variant"), feedID("ipv4", "A"), "V", "file://"+filepath.Join(fx.src, "V.txt")
	maps.Copy(variant, more)
	fx.settings["feeds/ipv4"]["feeds"] = append(feeds, variant)
	return variant
}

// GIVEN a variant that is never updated and has an address of its own WHEN a group takes it in place of its feed THEN it has the list of that
// address: no later check would replace that of the feed.
func TestAVariantThatIsNeverUpdatedIsDownloadedFromItsOwnAddress(t *testing.T) {
	t.Parallel()
	fx := sharedFixture(t)
	variant := fx.variantOf(t, "93.184.230.1\n", map[string]any{"updateFrequency": "Never"})
	rows(fx.group("ipv4")["entries"])[0]["ref"] = variant["id"]
	fx.reply(t)
	fx.mustRun(t, Request{Trigger: "apply"})
	fx.wantMembers(t, "with the variant", "ip-set/Abuse/ipv4", "93.184.217.1", "93.184.230.1")
}

// GIVEN a variant on Hold with a list of its own that its group has switched off, and a restart
// WHEN the feed it was made from has its copy again and leaves, and the variant is used THEN it is not given that feed's list.
func TestAVariantOnHoldWithoutAUseKeepsItsOwnListOverARestart(t *testing.T) {
	t.Parallel()
	fx := sharedFixture(t)
	variant := fx.variantOf(t, "93.184.230.1\n", nil)
	fx.group("ipv4")["entries"] = append(fx.group("ipv4")["entries"].([]any), map[string]any{"ref": variant["id"]})
	fx.reply(t)
	fx.mustRun(t, Request{Trigger: "manual", Scope: "both", Force: "download"})
	entries := rows(fx.group("ipv4")["entries"])
	variant["state"], entries[2]["enabled"] = "hold", false
	fx.reply(t)
	fx.mustRun(t, Request{Trigger: "apply"})
	if err := os.RemoveAll(filepath.Join(fx.db, "original")); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		fx.mustRun(t, manual())
	}
	entries[0]["enabled"], entries[2]["enabled"] = false, true
	fx.reply(t)
	fx.mustRun(t, Request{Trigger: "apply"})
	fx.wantMembers(t, "with the variant", "ip-set/Abuse/ipv4", "93.184.217.1", "93.184.230.1")
}

// answersWith is a lookup that gives every name the IPv4 address addr.
func answersWith(addr string) func(context.Context, string, string) ([]netip.Addr, error) {
	return func(_ context.Context, network, _ string) ([]netip.Addr, error) {
		if network == "ip4" {
			return []netip.Addr{netip.MustParseAddr(addr)}, nil
		}
		return nil, errors.New("no answer")
	}
}

package update

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedstage"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/worklist"
)

// openAt is the failures open in fx's state, one line each: the resource, its stage, code and since.
func openAt(t *testing.T, fx *loopFixture) []string {
	t.Helper()
	failures, err := ReadFailures(fx.state)
	if err != nil {
		t.Fatal(err)
	}
	lines := []string{}
	for _, f := range failures {
		lines = append(lines, fmt.Sprintf("%s %s %s %d", f.Resource, f.Stage, f.Code, f.Since))
	}
	return lines
}

func wantOpen(t *testing.T, fx *loopFixture, when string, want ...string) {
	t.Helper()
	if got := openAt(t, fx); !slices.Equal(got, want) {
		t.Errorf("%s: open\n got  %q\n want %q", when, got, want)
	}
}

// must runs req and wants it to end without an error, or with one.
func must(t *testing.T, fx *loopFixture, req Request, at int64, fails bool) {
	t.Helper()
	if err := timedRun(t, fx, req, at, at+10); (err != nil) != fails {
		t.Fatalf("the Update at %d = %v, want failing %t", at, err, fails)
	}
}

func lose(t *testing.T, paths ...string) {
	t.Helper()
	for _, path := range paths {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
}

func groupOf(fx *loopFixture, projection string) map[string]any {
	return fx.settings[projection]["groups"].([]any)[0].(map[string]any)
}

// setPreScript gives the first IPv4 group's feeds, or those of the headers alone, the pre-script name.
func setPreScript(fx *loopFixture, name string, headers ...string) {
	for _, row := range rows(groupOf(fx, "feeds/ipv4")["feeds"]) {
		if len(headers) == 0 || slices.Contains(headers, str(row, "header")) {
			row["preScript"] = name
		}
	}
}

const (
	openA = "feed/ipv4:A_v4 download feed_fetch_failed 1000"
	openD = "feed/dnsbl:D download feed_fetch_failed 1000"
)

// failingFeeds is a box whose feeds A (IPv4) and D (DNSBL) were published, and then failed to download at 1000.
func failingFeeds(t *testing.T) *loopFixture {
	t.Helper()
	fx := newLoopFixture(t)
	must(t, fx, manual(), 500, false)
	lose(t, filepath.Join(fx.src, "A.txt"), filepath.Join(fx.src, "D.txt"))
	must(t, fx, Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4", "dnsbl:D"}}, 1000, false)
	wantOpen(t, fx, "after the failed downloads", openD, openA)
	return fx
}

// GIVEN feeds that failed to download
// THEN each is open under its own feed, with the names a text needs, though an IP feed's issue names the set of its group.
func TestAnOpenFailureNamesTheFeedAndItsGroup(t *testing.T) {
	fx := failingFeeds(t)
	got, err := ReadFailures(fx.state)
	if err != nil || len(got) != 2 {
		t.Fatalf("failures %+v, %v; want two", got, err)
	}
	if d := got[0]; d.Feed != "D" || d.Group != "Ads" || d.Message == "" {
		t.Errorf("the DNSBL feed's: %+v", d)
	}
	if a := got[1]; a.Feed != "A" || a.Group != "Abuse" || a.Message == "" {
		t.Errorf("the IPv4 feed's: %+v", a)
	}
}

// GIVEN an rsync feed whose daemon refuses the login, and sends it back
// THEN the failure is rsync's, with its exit code, and holds neither what rsync printed nor the login.
func TestARefusedRsyncLoginIsAnRsyncFailureWithItsExitCode(t *testing.T) {
	fx := newLoopFixture(t)
	groupOf(fx, "feeds/ipv4")["feeds"] = []any{map[string]any{"header": "A", "state": "enabled", "format": "rsync",
		"url": "rsync://192.0.2.9/feeds/list.txt", "credentials": "someuser:hunter2"}}
	fx.reply(t)
	loop := fx.loop()
	loop.RsyncBin = filepath.Join(t.TempDir(), "rsync")
	script(t, loop.RsyncBin, "echo '@ERROR: auth failed on module feeds: someuser hunter2'\nexit 5")
	if _, err := fx.runLoop(t, loop, manual()); err != nil {
		t.Fatal(err)
	}
	got, err := ReadFailures(fx.state)
	if err != nil || len(got) != 1 {
		t.Fatalf("failures %+v, %v; want one", got, err)
	}
	if f := got[0]; f.Resource != "feed/ipv4:A_v4" || f.Code != "rsync_failed" || !strings.HasSuffix(f.Message, ": rsync exit 5") {
		t.Errorf("%+v, want rsync_failed whose message ends in rsync exit 5", f)
	}
	if text := fmt.Sprintf("%+v", got) + fx.logged(t); strings.Contains(text, "@ERROR") || strings.Contains(text, "someuser") || strings.Contains(text, "hunter2") {
		t.Errorf("the failure or the log holds rsync's output or the login: %s", text)
	}
}

// GIVEN open failures of feeds
// WHEN an Update does not download them THEN they stay, with the time they opened at.
func TestAnUpdateThatDoesNotTryAFeedLeavesItsFailureOpen(t *testing.T) {
	markers := func(fx *loopFixture) []string {
		return []string{filepath.Join(fx.db, "original", "A_v4.fail"), filepath.Join(fx.db, "dnsbl", "D.fail")}
	}
	for _, tc := range []struct {
		name  string
		given func(t *testing.T, fx *loopFixture)
		req   Request
		fails bool
	}{
		{"another feed is due", func(t *testing.T, fx *loopFixture) { lose(t, markers(fx)...) },
			Request{Trigger: "scheduled", Feeds: []string{"ipv4:B_v4"}}, false},
		{"a manual Update that uses the lists it has", func(t *testing.T, fx *loopFixture) { lose(t, markers(fx)...) }, manual(), false},
		{"a Reload", func(t *testing.T, fx *loopFixture) {}, Request{Trigger: "manual", Scope: "both", Force: "parse"}, false},
		{"set to Never, one without its saved download", func(t *testing.T, fx *loopFixture) {
			groupOf(fx, "feeds/ipv4")["updateFrequency"], groupOf(fx, "feeds/dnsbl")["updateFrequency"] = "Never", "Never"
			lose(t, filepath.Join(fx.db, "original", "A_v4.orig"))
		}, manual(), false},
		{"nothing is due", func(t *testing.T, fx *loopFixture) { lose(t, markers(fx)...) }, Request{Trigger: "scheduled"}, false},
		{"past the retry cap", func(t *testing.T, fx *loopFixture) { fx.settings["ingest"]["skipFeedLimit"] = 1 },
			Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4", "dnsbl:D"}}, false},
		{"the Update fails before its feeds", func(t *testing.T, fx *loopFixture) { fx.logs = filepath.Join(fx.state, "missing") }, manual(), true},
		{"pfBlockerNG is switched off", func(t *testing.T, fx *loopFixture) { fx.settings["ingest"]["packageDisabled"] = true },
			Request{Trigger: "apply"}, false},
		{"outside the apply window", func(t *testing.T, fx *loopFixture) { fx.settings["ingest"]["applyWindow"] = "05:00-06:00" },
			Request{Trigger: "scheduled", Feeds: []string{"ipv4:B_v4"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := failingFeeds(t)
			tc.given(t, fx)
			fx.reply(t)
			at := time.Date(1970, 1, 1, 12, 0, 0, 0, time.Local).Unix() // the day of the failures, outside the window
			must(t, fx, tc.req, at, tc.fails)
			wantOpen(t, fx, tc.name, openD, openA)
		})
	}
}

// GIVEN open failures of an IP and a DNSBL feed
// WHEN a feed downloads again THEN its failure closes and the other's stays; one that still fails keeps its time.
func TestAFeedThatDownloadsClosesItsOwnFailure(t *testing.T) {
	fx := failingFeeds(t)
	touch(t, filepath.Join(fx.src, "A.txt"), "93.184.216.1\n")
	must(t, fx, Request{Trigger: "manual", Scope: "ip", Force: "none"}, 2000, false)
	wantOpen(t, fx, "after an Update of the IP feeds", openD)
	must(t, fx, Request{Trigger: "scheduled", Feeds: []string{"dnsbl:D"}}, 3000, false)
	wantOpen(t, fx, "after D failed again", openD)
	touch(t, filepath.Join(fx.src, "D.txt"), "ads.example\n")
	must(t, fx, Request{Trigger: "scheduled", Feeds: []string{"dnsbl:D"}}, 4000, false)
	wantOpen(t, fx, "after D answered")
	lose(t, filepath.Join(fx.src, "D.txt"))
	must(t, fx, Request{Trigger: "scheduled", Feeds: []string{"dnsbl:D"}}, 5000, false)
	wantOpen(t, fx, "after D failed anew", "feed/dnsbl:D download feed_fetch_failed 5000")
}

// WHEN the feed leaves the settings, or is disabled THEN the next Update, whatever it runs, closes its failure.
func TestAFeedThatLeavesTheSettingsClosesItsFailure(t *testing.T) {
	for name, change := range map[string]func(fx *loopFixture){
		"removed": func(fx *loopFixture) {
			groupOf(fx, "feeds/ipv4")["feeds"] = groupOf(fx, "feeds/ipv4")["feeds"].([]any)[1:]
		},
		"disabled": func(fx *loopFixture) {
			groupOf(fx, "feeds/ipv4")["feeds"].([]any)[0].(map[string]any)["state"] = "disabled"
		},
		"its group disabled": func(fx *loopFixture) {
			groupOf(fx, "feeds/ipv4")["action"] = "Disabled"
		},
	} {
		t.Run(name, func(t *testing.T) {
			fx := failingFeeds(t)
			change(fx)
			fx.reply(t)
			must(t, fx, Request{Trigger: "apply"}, 2000, false)
			wantOpen(t, fx, name, openD)
		})
	}
}

// A feed on hold that has its list is not downloaded again: no later Update could close its failure.
func TestAHeldFeedClosesItsFailure(t *testing.T) {
	for _, frequency := range []string{"01hour", "Never"} {
		fx := failingFeeds(t)
		group := groupOf(fx, "feeds/ipv4")
		group["updateFrequency"], group["feeds"].([]any)[0].(map[string]any)["state"] = frequency, "hold"
		fx.reply(t)
		must(t, fx, manual(), 2000, false)
		wantOpen(t, fx, "on hold, "+frequency, openD)
	}
}

// GIVEN an open failure of a check, outside the apply window, which no build follows
// WHEN the feed answers again, unchanged THEN its failure closes: the check settled it.
func TestACheckOutsideTheWindowOpensAndClosesAFailure(t *testing.T) {
	fx := newLoopFixture(t)
	must(t, fx, manual(), 500, false)
	fx.settings["ingest"]["applyWindow"] = "05:00-06:00"
	fx.reply(t)
	noon := time.Date(2026, 1, 1, 12, 0, 0, 0, time.Local).Unix()
	check := Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4", "ipv4:B_v4"}}
	baseline := filepath.Join(fx.db, "original", "A_v4.orig")
	held := baseline + ".held"
	if err := os.Rename(baseline, held); err != nil {
		t.Fatal(err)
	}
	mkdirs(t, baseline) // a baseline that is no file fails the check
	touch(t, filepath.Join(fx.src, "B.txt"), "93.184.217.2\n")
	must(t, fx, check, noon, false)
	want := fmt.Sprintf("feed/ipv4:A_v4 download baseline_unavailable %d", noon)
	wantOpen(t, fx, "after the failed check", want)
	lose(t, baseline)
	if err := os.Rename(held, baseline); err != nil {
		t.Fatal(err)
	}
	must(t, fx, check, noon+900, false)
	wantOpen(t, fx, "after a check that found it unchanged")
}

// GIVEN a feed whose pre-script fails
// WHEN its source then fails, at a check or a download, THEN both failures are open: the script did not run again. Once the source
// answers unchanged the script's stays, until a run in which the script works.
func TestAFailedDownloadLeavesTheScriptsFailureOpen(t *testing.T) {
	fx := newLoopFixture(t)
	scripts := filepath.Join(fx.root, "scripts")
	mkdirs(t, scripts)
	fx.scriptDirs = []string{scripts}
	setPreScript(fx, "ip_pre_x.sh")
	fx.reply(t)
	script(t, filepath.Join(scripts, "ip_pre_x.sh"), "exit 0")
	must(t, fx, manual(), 500, false)
	noon := time.Date(2026, 1, 1, 12, 0, 0, 0, time.Local).Unix()
	onlyA := Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}}
	row := func(stage, code string) string { return fmt.Sprintf("feed/ipv4:A_v4 %s %s %d", stage, code, noon) }

	script(t, filepath.Join(scripts, "ip_pre_x.sh"), "exit 1")
	must(t, fx, onlyA, noon, false)
	wantOpen(t, fx, "after the script failed", row("script", "script_failed"))

	source := filepath.Join(fx.src, "A.txt")
	if err := os.Rename(source, source+".away"); err != nil {
		t.Fatal(err)
	}
	must(t, fx, Request{Trigger: "manual", Scope: "ip", Force: "download"}, noon+900, false)
	got := openAt(t, fx)
	if !slices.Contains(got, row("download", "feed_fetch_failed")) || !slices.Contains(got, row("script", "script_failed")) {
		t.Errorf("after a failed download: open %q, want the download's and the script's of A", got)
	}
	if err := os.Rename(source+".away", source); err != nil {
		t.Fatal(err)
	}
	must(t, fx, onlyA, noon+1800, false)
	if got := openAt(t, fx); slices.Contains(got, row("download", "feed_fetch_failed")) || !slices.Contains(got, row("script", "script_failed")) {
		t.Errorf("after the source answered: open %q, want the script's of A and not the download's", got)
	}

	fx.settings["ingest"]["applyWindow"] = "05:00-06:00"
	fx.reply(t)
	baseline := filepath.Join(fx.db, "original", "A_v4.orig")
	if err := os.Rename(baseline, baseline+".held"); err != nil {
		t.Fatal(err)
	}
	mkdirs(t, baseline) // a baseline that is no file fails the check
	check := Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4", "dnsbl:D"}}
	touch(t, filepath.Join(fx.src, "D.txt"), "new.example\n")
	must(t, fx, check, noon+2700, false)
	if got := openAt(t, fx); !slices.Contains(got, row("download", "baseline_unavailable")) || !slices.Contains(got, row("script", "script_failed")) {
		t.Errorf("after a failed check: open %q, want the check's and the script's of A", got)
	}
	lose(t, baseline)
	if err := os.Rename(baseline+".held", baseline); err != nil {
		t.Fatal(err)
	}
	must(t, fx, check, noon+3600, false)
	if got := openAt(t, fx); slices.Contains(got, row("download", "baseline_unavailable")) || !slices.Contains(got, row("script", "script_failed")) {
		t.Errorf("after an unchanged check: open %q, want the script's of A alone", got)
	}

	fx.settings["ingest"]["applyWindow"] = ""
	fx.reply(t)
	script(t, filepath.Join(scripts, "ip_pre_x.sh"), "exit 0")
	must(t, fx, Request{Trigger: "manual", Scope: "both", Force: "download"}, noon+4500, false)
	wantOpen(t, fx, "after the script worked")
}

// GIVEN a feed whose pre-script fails (issue #5337): on the copy Core has, or on a new download, which Core does not keep
// WHEN a Reload parses the copy again and the script works
// THEN the failure on the copy closes, and the one on the new download stays until the source is asked again. An Update that leaves the feed
// as it is before that closes neither.
func TestAReloadClosesTheFailureOfTheCopyItParses(t *testing.T) {
	for _, tc := range []struct {
		name    string
		changed bool
		after   []string
	}{
		{"the script failed on the copy", false, nil},
		{"the script failed on a new download", true, []string{"feed/ipv4:A_v4 script script_failed 1000"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newLoopFixture(t)
			scripts := filepath.Join(fx.root, "scripts")
			mkdirs(t, scripts)
			fx.scriptDirs = []string{scripts}
			setPreScript(fx, "ip_pre_x.sh")
			fx.reply(t)
			script(t, filepath.Join(scripts, "ip_pre_x.sh"), "exit 0")
			must(t, fx, manual(), 500, false)
			onlyA := Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}}

			script(t, filepath.Join(scripts, "ip_pre_x.sh"), "exit 1")
			if tc.changed {
				touch(t, filepath.Join(fx.src, "A.txt"), "93.184.217.9\n")
			}
			must(t, fx, onlyA, 1000, false)
			wantOpen(t, fx, "after the script failed", "feed/ipv4:A_v4 script script_failed 1000")

			script(t, filepath.Join(scripts, "ip_pre_x.sh"), "exit 0")
			// set to Never and without its saved download, the feed is left as it is: nothing settles its failure (issue #5857)
			group, baseline := groupOf(fx, "feeds/ipv4"), filepath.Join(fx.db, "original", "A_v4.orig")
			frequency := group["updateFrequency"]
			group["updateFrequency"] = "Never"
			fx.reply(t)
			if err := os.Rename(baseline, baseline+".away"); err != nil {
				t.Fatal(err)
			}
			for _, force := range []string{"none", "parse", "both"} {
				must(t, fx, Request{Trigger: "manual", Scope: "both", Force: force}, 1500, false)
				wantOpen(t, fx, "set to Never, force "+force, "feed/ipv4:A_v4 script script_failed 1000")
			}
			if err := os.Rename(baseline+".away", baseline); err != nil {
				t.Fatal(err)
			}
			group["updateFrequency"] = frequency
			fx.reply(t)

			must(t, fx, Request{Trigger: "manual", Scope: "both", Force: "parse"}, 2000, false)
			wantOpen(t, fx, "after the Reload", tc.after...)
			must(t, fx, onlyA, 3000, false)
			wantOpen(t, fx, "after the source was asked")
		})
	}
}

// GIVEN feeds whose pre-script fails on a download with the bytes of the copy Core has
// WHEN a Reload parses the copy and the script works THEN the failures close: it parsed the same list.
func TestAReloadClosesTheFailureOfADownloadLikeTheCopy(t *testing.T) {
	fx := newLoopFixture(t)
	scripts := filepath.Join(fx.root, "scripts")
	mkdirs(t, scripts)
	fx.scriptDirs = []string{scripts}
	setPreScript(fx, "ip_pre_x.sh")
	fx.reply(t)
	script(t, filepath.Join(scripts, "ip_pre_x.sh"), "exit 0")
	must(t, fx, manual(), 500, false)
	script(t, filepath.Join(scripts, "ip_pre_x.sh"), "exit 1")
	must(t, fx, Request{Trigger: "manual", Scope: "ip", Force: "download"}, 1000, false)
	wantOpen(t, fx, "after the script failed", "feed/ipv4:A_v4 script script_failed 1000", "feed/ipv4:B_v4 script script_failed 1000")
	script(t, filepath.Join(scripts, "ip_pre_x.sh"), "exit 0")
	must(t, fx, Request{Trigger: "manual", Scope: "ip", Force: "parse"}, 2000, false)
	wantOpen(t, fx, "after the Reload")
}

// GIVEN a feed whose pre-script failed on the copy Core has
// WHEN it fails on a new download too THEN one failure is open, since the first.
func TestAFailureOnTheCopyKeepsItsTimeWhenANewDownloadFailsToo(t *testing.T) {
	fx := newLoopFixture(t)
	scripts := filepath.Join(fx.root, "scripts")
	mkdirs(t, scripts)
	fx.scriptDirs = []string{scripts}
	setPreScript(fx, "ip_pre_x.sh")
	fx.reply(t)
	script(t, filepath.Join(scripts, "ip_pre_x.sh"), "exit 0")
	must(t, fx, manual(), 500, false)
	script(t, filepath.Join(scripts, "ip_pre_x.sh"), "exit 1")
	onlyA := Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}}
	must(t, fx, onlyA, 1000, false)
	wantOpen(t, fx, "after the copy", "feed/ipv4:A_v4 script script_failed 1000")
	touch(t, filepath.Join(fx.src, "A.txt"), "93.184.217.9\n")
	must(t, fx, onlyA, 2000, false)
	wantOpen(t, fx, "after both", "feed/ipv4:A_v4 script script_failed 1000")
}

// GIVEN a download that fails while its count of the day cannot be written THEN the Update fails, and the failure is recorded.
func TestAFailedDownloadIsRecordedThoughItsCountIsNot(t *testing.T) {
	fx := newLoopFixture(t)
	u := fx.updater(t, manual())
	u.stateDir = filepath.Join(fx.root, "gone")
	u.stages = map[string]*feedstage.Stage{"ipv4": {Paths: feedstage.Paths{FeedDir: filepath.Join(fx.db, "original")}, Fetcher: &feedfetch.Fetcher{}}}
	u.plan = worklist.Plan{Items: []worklist.Item{{Feed: feedstage.Feed{ID: "ipv4:A_v4", Kind: "ipv4", Name: "A_v4", Format: "auto",
		State: "enabled", Source: "file:///nowhere/A.txt"}, Change: feedstage.Change{Force: "download"}}}}
	if err := u.runFeeds("ipv4"); err == nil {
		t.Fatal("the feeds ran on, want the error of the count")
	}
	if got := u.works["feed/ipv4:A_v4"]; len(got) != 1 || got[0].Stage != "download" {
		t.Errorf("recorded %+v, want the failed download", got)
	}
}

// GIVEN sets the last apply could not load
// THEN only an apply with a whole result, of the scope that holds the set, closes their failures.
func TestASetStaysOpenUntilAnApplyLoadsIt(t *testing.T) {
	fx := newLoopFixture(t)
	failApply(t, fx, `{"version":2,"failed":[{"id":"ip-set/Abuse/ipv4","stage":"apply","message":"table limit"},`+
		`{"id":"ip-set/DNSBLIP/ipv4","stage":"fetch","message":"no body"}]}`, "1")
	must(t, fx, manual(), 1000, true)
	abuse, dnsblip := "ip-set/Abuse/ipv4 apply set_not_applied 1000", "ip-set/DNSBLIP/ipv4 apply set_not_read 1000"
	wantOpen(t, fx, "after the failed apply", abuse, dnsblip)
	if got, _ := ReadFailures(fx.state); len(got) != 2 || got[0].Group != "Abuse" || got[0].Message != "table limit" {
		t.Errorf("failures %+v, want the group and the apply's message", got)
	}
	failApply(t, fx, "", "1")
	must(t, fx, manual(), 2000, true)
	wantOpen(t, fx, "after an apply without a result", abuse, dnsblip)
	succeedApply(t, fx)
	must(t, fx, Request{Trigger: "manual", Scope: "dnsbl", Force: "none"}, 3000, false)
	wantOpen(t, fx, "after an apply of the DNSBL's sets", abuse)
	must(t, fx, manual(), 4000, false)
	wantOpen(t, fx, "after an apply of every set")
	failApply(t, fx, `{"version":2,"failed":[{"id":"ip-set/Abuse/ipv4","stage":"apply","message":"table limit"}]}`, "1")
	must(t, fx, Request{Trigger: "manual", Scope: "both", Force: "parse"}, 5000, true)
	wantOpen(t, fx, "after it failed again", "ip-set/Abuse/ipv4 apply set_not_applied 5000")
	succeedApply(t, fx)
	fx.settings["ingest"]["packageDisabled"] = true
	fx.reply(t)
	must(t, fx, Request{Trigger: "apply"}, 6000, false)
	wantOpen(t, fx, "after the apply that takes the sets down")
}

// extrasAnswer makes every Extras verb answer rows, by the verb's name, while the test runs.
func extrasAnswer(t *testing.T) map[string][]feedfetch.ExtrasRow {
	t.Helper()
	prev, rows := extrasRun, map[string][]feedfetch.ExtrasRow{}
	t.Cleanup(func() { extrasRun = prev })
	extrasRun = func(_ *feedfetch.Fetcher, _ context.Context, v feedfetch.ExtrasVerb) (int, feedfetch.ExtrasResult) {
		for _, row := range rows[v.Name] {
			if !row.OK {
				return 1, feedfetch.ExtrasResult{Rows: rows[v.Name]}
			}
		}
		return 0, feedfetch.ExtrasResult{OK: true, Rows: rows[v.Name]}
	}
	return rows
}

// GIVEN a GeoIP and a Blacklist download that fail, one with an error that quotes its URL
// THEN both are open without the log being read, and no user, password or key of the settings is in the state or the answer, while
// the token typed into the provider's URL, no known secret, is (#5492);
// an Update that does not run them leaves them, one that downloads them closes them, and so does switching one off.
func TestAnExtrasFailureIsOpenWithoutASecret(t *testing.T) {
	const password, key = "hunter2-PROVIDER", "TOKENsecret0123"
	setup := func(t *testing.T) (*loopFixture, map[string][]feedfetch.ExtrasRow) {
		fx := newLoopFixture(t)
		fx.settings["extras"] = map[string]any{"maxmindAccount": "12345678", "maxmindKey": "MMKEYsecret01"}
		fx.settings["schedule"] = map[string]any{"categoryUpdates": true, "categoryProviders": []any{map[string]any{"id": "ut1",
			"title": "UT1", "selected": true, "categories": "ads", "feed": "https://lists.example/k/ut1.tar.gz?token=" + key,
			"username": "listuser", "password": password}}}
		fx.reply(t)
		rows := extrasAnswer(t)
		rows["dcc"] = []feedfetch.ExtrasRow{{Kind: "geoip", Download: "GeoLite2-Country.tar.gz",
			Result: feedfetch.Result{Stage: "fetch", Reason: "401 Unauthorized", Status: 401}}}
		rows["bl"] = []feedfetch.ExtrasRow{{Kind: "blacklist", Download: "ut1.tar.gz", Provider: "ut1", Result: feedfetch.Result{Stage: "fetch",
			Reason: `Get "https://listuser:` + password + `@lists.example/k/ut1.tar.gz?token=` + key + `": refused MMKEYsecret01`}}}
		must(t, fx, Request{Trigger: "scheduled", Extras: []string{"extra:dcc", "extra:bl"}}, 1000, false)
		wantOpen(t, fx, "after the failed Extras", "extra/blacklist/ut1 download extra_failed 1000",
			"extra/geoip/GeoLite2-Country.tar.gz download http_status 1000")
		return fx, rows
	}
	t.Run("no secret", func(t *testing.T) {
		fx, _ := setup(t)
		got, _ := ReadFailures(fx.state)
		if len(got) != 2 || got[0].Provider != "ut1" || fmt.Sprint(got[1].Params) != "map[status:401]" {
			t.Errorf("failures of %d entries, want the provider and the HTTP status", len(got))
		}
		state, err := os.ReadFile(filepath.Join(fx.state, updaterStateName))
		if err != nil {
			t.Fatal(err)
		}
		for i, secret := range []string{password, "listuser", "MMKEYsecret01"} {
			if strings.Contains(string(state)+fmt.Sprint(got), secret) {
				t.Errorf("secret %d of the fixture is in the state or the answer", i) // which, not the text around it
			}
		}
		if len(got) > 0 && !strings.Contains(got[0].Message, "lists.example/k/ut1.tar.gz?token="+key) {
			t.Errorf("the message %q does not tell the URL as the provider has it", got[0].Message)
		}
	})
	t.Run("closes", func(t *testing.T) {
		fx, rows := setup(t)
		must(t, fx, Request{Trigger: "apply"}, 2000, false)
		wantOpen(t, fx, "after an Update without Extras", "extra/blacklist/ut1 download extra_failed 1000",
			"extra/geoip/GeoLite2-Country.tar.gz download http_status 1000")
		rows["dcc"][0].Result = feedfetch.Result{OK: true}
		must(t, fx, Request{Trigger: "scheduled", Extras: []string{"extra:dcc"}}, 3000, false)
		wantOpen(t, fx, "after the GeoIP download", "extra/blacklist/ut1 download extra_failed 1000")
		fx.settings["schedule"]["categoryUpdates"] = false
		fx.reply(t)
		must(t, fx, Request{Trigger: "apply"}, 4000, false)
		wantOpen(t, fx, "after the Blacklist was switched off")
	})
}

// GIVEN a part of a build that fails
// THEN it is open; an Update in which the part works again closes it.
func TestAPartOfABuildOpensAndClosesItsFailure(t *testing.T) {
	top1m := func(fx *loopFixture) {
		policy := fx.settings["policy/dnsbl"]
		policy["top1m"], policy["top1mCount"], policy["top1mInclusions"] = true, int64(2), []any{map[string]any{"tld": "com"}}
	}
	europe := func(t *testing.T, fx *loopFixture) {
		groups := []any{}
		for _, name := range continents {
			groups = append(groups, map[string]any{"name": name, "action": "Disabled"})
		}
		groups[slices.Index(continents, "pfB_Europe")] = map[string]any{"name": "pfB_Europe", "action": "Deny_Inbound", "listClass": "deny",
			"countriesV4": []any{map[string]any{"code": "DE"}}}
		fx.settings["feeds/geoip"] = map[string]any{"groups": groups}
		mkdirs(t, filepath.Join(fx.geoip, "cc"))
		touch(t, filepath.Join(fx.geoip, "cc", "DE_v4.txt"), "93.184.218.0/24\n")
	}
	for _, tc := range []struct {
		name        string
		breaks, fix func(t *testing.T, fx *loopFixture)
		want        []string
	}{
		{"the country lookup", func(t *testing.T, fx *loopFixture) {
			touch(t, filepath.Join(fx.geoip, "GeoLite2-Country.mmdb"), "not a MaxMind database")
		}, func(t *testing.T, fx *loopFixture) { lose(t, filepath.Join(fx.geoip, "GeoLite2-Country.mmdb")) },
			[]string{"geoip dedup country_lookup_failed 1000"}},
		{"the DNSBL", func(t *testing.T, fx *loopFixture) {
			fx.settings["policy/dnsbl"]["safeSearch"] = true
			touch(t, filepath.Join(fx.share, "pfb_dnsbl.safesearch.conf"), "local-data: \"a,b.example A 192.0.2.1\"\n")
		}, func(t *testing.T, fx *loopFixture) {
			touch(t, filepath.Join(fx.share, "pfb_dnsbl.safesearch.conf"), "local-data: \"ok.example A 192.0.2.1\"\n")
		}, []string{"dnsbl/safesearch parse safesearch_row_refused 1000"}},
		{"the kept lists", func(t *testing.T, fx *loopFixture) {
			touch(t, filepath.Join(fx.state, "lists"), "a file, so no folder can be made")
		},
			func(t *testing.T, fx *loopFixture) { lose(t, filepath.Join(fx.state, "lists")) },
			append(slices.Repeat([]string{"dnsbl/feeds apply feed_lists_not_kept 1000"}, 4), // put back and kept: the feeds', and DNSBLIP's
				slices.Repeat([]string{"ip-set/feeds apply feed_lists_not_kept 1000"}, 2)...)},
		{"the TOP1M whitelist", func(t *testing.T, fx *loopFixture) {
			top1m(fx)
			touch(t, filepath.Join(fx.db, "pfbalexawhitelist.txt"), "kept.com\n")
		},
			func(t *testing.T, fx *loopFixture) { touch(t, filepath.Join(fx.db, "top-1m.csv"), "1,www.new.com\n") },
			[]string{"dnsbl/top1m parse top1m_whitelist_failed 1000"}},
		{"the country data", func(t *testing.T, fx *loopFixture) { europe(t, fx) },
			func(t *testing.T, fx *loopFixture) { touch(t, filepath.Join(fx.geoip, "cc", ".geoip_isos"), "DE\n") },
			[]string{"geoip parse country_data_missing 1000"}},
		{"a continent set", func(t *testing.T, fx *loopFixture) {
			europe(t, fx)
			touch(t, filepath.Join(fx.geoip, "cc", ".geoip_isos"), "DE\n")
			mkdirs(t, filepath.Join(fx.db, "original", "pfB_Europe_v4.orig")) // a folder where its baseline belongs
		}, func(t *testing.T, fx *loopFixture) { lose(t, filepath.Join(fx.db, "original", "pfB_Europe_v4.orig")) },
			[]string{"geoip parse continent_set_failed 1000"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newLoopFixture(t)
			extrasAnswer(t)
			tc.breaks(t, fx)
			fx.reply(t)
			must(t, fx, manual(), 1000, false)
			wantOpen(t, fx, "broken", tc.want...)
			tc.fix(t, fx)
			must(t, fx, manual(), 2000, false)
			wantOpen(t, fx, "mended")
		})
	}
}

// Every Update asks whether the DNSBL bypass list can become a Group Policy, so one of any scope opens and closes that failure.
func TestABypassListThatCannotBecomeAPolicyIsOpen(t *testing.T) {
	fx := newLoopFixture(t)
	fx.settings["dns"]["groupPolicy"], fx.settings["dns"]["groupPolicyBypassList"] = true, []any{map[string]any{"cidr": "192.0.2.1"}}
	fx.settings["policy/clients"] = clientSettings(t, "")["policy/clients"]
	groups := fx.settings["policy/clients"]["userGroups"].([]any)
	taken := append(slices.Clone(groups), map[string]any{"id": "user-group.migrated-dnsbl-bypass", "name": "Mine",
		"users": []any{}, "networks": []any{map[string]any{"network": "198.51.100.0/24"}}, "aliases": []any{}})
	fx.settings["policy/clients"]["userGroups"] = taken
	fx.reply(t)
	ip := Request{Trigger: "manual", Scope: "ip", Force: "none"}
	must(t, fx, ip, 1000, false)
	wantOpen(t, fx, "with its User Group's ID taken", "dnsbl apply bypass_migration_refused 1000")
	must(t, fx, manual(), 2000, false)
	wantOpen(t, fx, "after another Update", "dnsbl apply bypass_migration_refused 1000")
	fx.settings["policy/clients"]["userGroups"] = groups
	fx.reply(t)
	must(t, fx, ip, 3000, false)
	wantOpen(t, fx, "with the ID free")
	fx.settings["policy/clients"]["userGroups"] = taken
	fx.reply(t)
	must(t, fx, ip, 4000, false)
	wantOpen(t, fx, "with the ID taken again", "dnsbl apply bypass_migration_refused 4000")
	fx.settings["dns"]["groupPolicyBypassList"] = []any{}
	fx.reply(t)
	must(t, fx, ip, 5000, false)
	wantOpen(t, fx, "with the list empty")
}

// GIVEN a country conversion that fails THEN it is open, and the next one that succeeds closes it.
func TestAFailedCountryConversionIsOpen(t *testing.T) {
	fx := newLoopFixture(t)
	fx.settings["extras"] = map[string]any{"maxmindAccount": "12345678", "maxmindKey": "key"}
	fx.reply(t)
	prev := extrasRun
	t.Cleanup(func() { extrasRun = prev })
	extrasRun = func(_ *feedfetch.Fetcher, ctx context.Context, v feedfetch.ExtrasVerb) (int, feedfetch.ExtrasResult) {
		return 2, feedfetch.ExtrasResult{OK: v.Convert(ctx)} // there is no file to convert
	}
	must(t, fx, Request{Trigger: "scheduled", Extras: []string{"extra:dcc"}}, 1000, false)
	wantOpen(t, fx, "after the conversion", conversionWork+" parse country_conversion_failed 1000")
	fx.settings["extras"] = map[string]any{} // TOP1M alone: dcc converts all the same, but no GeoIP is asked for
	policy := fx.settings["policy/dnsbl"]
	policy["top1m"], policy["top1mCount"], policy["top1mInclusions"] = true, int64(2), []any{map[string]any{"tld": "com"}}
	fx.reply(t)
	touch(t, filepath.Join(fx.db, "top-1m.csv"), "1,top.com\n") // without its archive's copy, which has dcc run
	must(t, fx, Request{Trigger: "scheduled", Extras: []string{"extra:dcc"}}, 2000, false)
	wantOpen(t, fx, "with TOP1M alone")
	u := &updater{}
	u.didExtras(ExtrasOutcome{Converted: new(true)})
	if found, ok := u.works[conversionWork]; !ok || len(found) != 0 {
		t.Errorf("after one that succeeds: %v, %t; want it done without a failure", found, ok)
	}
}

// A check that finds the feed unchanged, which no run follows, settles its download and nothing the run does.
func TestAnUnchangedCheckSettlesTheDownloadAlone(t *testing.T) {
	t.Parallel()
	row := func(stage, code string) openWork {
		return openWork{"feed/ipv4:A_v4", Failure{Resource: "feed/ipv4:A_v4", Stage: stage, Code: code, Since: 1000}}
	}
	u := &updater{state: updaterState{OpenWork: []openWork{row("download", "http_status"), row("script", "script_failed"), row("parse", "ip_parse_failed"),
		{"feed/ipv4:B_v4", Failure{Resource: "feed/ipv4:B_v4", Stage: "parse", Code: "ip_parse_failed"}}}}}
	for range 2 { // a category that the settings select twice is two items of one ID
		u.checked("ipv4:A_v4")
		if got := u.works["feed/ipv4:A_v4"]; len(got) != 2 || got[0].Code != "script_failed" || got[1].Code != "ip_parse_failed" || len(u.works) != 1 {
			t.Errorf("work %+v, want the script's and the parse's failure once, of A alone", u.works)
		}
	}
	// a partial whois is a failed download too, but its list was built, so the script did run
	u.works = nil
	u.didFeed(worklist.Item{Feed: feedstage.Feed{ID: "ipv4:A_v4", Kind: "ipv4", Name: "A_v4", Format: "whois"}},
		feedstage.Result{Disposition: "failed", Stage: "whois", SourceChanged: true}, &apply.Issue{Stage: "download", Code: "whois_partial"})
	if got := u.works["feed/ipv4:A_v4"]; len(got) != 1 || got[0].Code != "whois_partial" {
		t.Errorf("after a partial whois %+v, want its failure alone", got)
	}
}

// A failure of work the settings no longer ask for closes: each switch, for its own work alone.
func TestWhatTheSettingsStillAskFor(t *testing.T) {
	t.Parallel()
	settings := func() map[string]map[string]any {
		return map[string]map[string]any{
			"extras":       {"maxmindAccount": "1", "maxmindKey": "key", "ipinfoToken": "token"},
			"policy/dnsbl": {"enabled": true, "top1m": true},
			"schedule": {"categoryUpdates": true, "categoryProviders": []any{map[string]any{"id": "ut1", "title": "UT1", "selected": true,
				"categories": "ads"}}},
			"feeds/ipv4": {"groups": []any{map[string]any{"name": "Abuse", "action": "Deny_Inbound", "listClass": "deny",
				"feeds": []any{map[string]any{"header": "A", "preScript": "pre.sh", "state": "enabled", "format": "auto", "url": "https://lists.example/a"}}}}},
			// a feed that holds the name of the selected category, which is not run then, but still asked for
			"feeds/dnsbl": {"groups": []any{map[string]any{"name": "Ads", "action": "unbound",
				"feeds": []any{map[string]any{"header": "UT1_ads", "postScript": "post.sh", "state": "enabled", "url": "https://lists.example/d"}}}}},
			"policy/clients": {"policies": []any{map[string]any{"id": "p1", "name": "Kids", "enabled": true}}},
		}
	}
	all := []string{"feed/ipv4:A_v4", "reload/ipv4:A_v4", "scripts/ipv4:A_v4", "extra/top1m", "extra/asn/asn.csv.gz", "extra/geoip/GeoLite2-Country.tar.gz",
		"extra/geoip/" + feedfetch.GeoIPCSV, conversionWork, "extra/blacklist/ut1", "feed/blacklist:ut1:ads", "dnsbl/top1m", "policy/p1",
		"dnsbl", "geoip", "ip-sets", "apply/ip-set/Abuse/ipv4", "ip-set/Abuse/ipv4", "dnsbl/safesearch", "scripts/dnsbl:UT1_ads"}
	for name, tc := range map[string]struct {
		off  func(s map[string]map[string]any)
		gone []string
	}{
		"nothing off":   {func(map[string]map[string]any) {}, nil},
		"TOP1M":         {func(s map[string]map[string]any) { s["policy/dnsbl"]["top1m"] = false }, []string{all[3], all[10]}},
		"ASN":           {func(s map[string]map[string]any) { s["extras"]["ipinfoToken"] = "" }, all[4:5]},
		"GeoIP account": {func(s map[string]map[string]any) { s["extras"]["maxmindAccount"] = "" }, all[5:8]},
		"GeoIP key":     {func(s map[string]map[string]any) { s["extras"]["maxmindKey"] = "" }, all[5:8]},
		"GeoIP CSV":     {func(s map[string]map[string]any) { s["extras"]["maxmindCsvDisabled"] = true }, all[6:7]},
		"Blacklist":     {func(s map[string]map[string]any) { s["schedule"]["categoryUpdates"] = false }, all[8:10]},
		"category":      {func(s map[string]map[string]any) { rows(s["schedule"]["categoryProviders"])[0]["categories"] = "games" }, all[9:10]},
		"policy":        {func(s map[string]map[string]any) { rows(s["policy/clients"]["policies"])[0]["enabled"] = false }, all[11:12]},
		"scripts": {func(s map[string]map[string]any) {
			rows(rows(s["feeds/ipv4"]["groups"])[0]["feeds"])[0]["preScript"] = ""
		}, all[2:3]},
		"group": {func(s map[string]map[string]any) { s["feeds/ipv4"]["groups"] = []any{} }, all[:3]},
	} {
		s := settings()
		tc.off(s)
		configured := (&updater{snap: s}).configured()
		if configured("group/ipv4:Abuse") {
			t.Errorf("%s: a failure an earlier version filed for a group's scripts stays open", name)
		}
		for _, work := range all {
			if got, want := configured(work), !slices.Contains(tc.gone, work); got != want {
				t.Errorf("%s: %s configured %t, want %t", name, work, got, want)
			}
		}
	}
}

// A feed that waits for a value of its credential set says which in its params.
func TestAFeedWithoutItsCredentialSaysWhich(t *testing.T) {
	fx := newLoopFixture(t)
	feed := groupOf(fx, "feeds/ipv4")["feeds"].([]any)[0].(map[string]any)
	feed["url"], feed["credential"] = "https://lists.example/{key}", "vendor"
	fx.reply(t)
	must(t, fx, manual(), 1000, false)
	got, err := ReadFailures(fx.state)
	if err != nil || len(got) != 1 || got[0].Code != "credential_missing" || got[0].Params["set"] != "vendor" || got[0].Params["fields"] == nil {
		t.Errorf("failures %+v, %v; want credential_missing with the set", got, err)
	}
}

// GIVEN two feeds of a group that name a pre-script which does not exist
// THEN each fails at its script, and has a failure of its own that names the script. A run of the other feed closes neither (#5976):
// each closes once its own feed runs without the script.
func TestARefusedListScriptIsItsFeeds(t *testing.T) {
	fx := newLoopFixture(t)
	setPreScript(fx, "gone.star")
	fx.reply(t)
	must(t, fx, manual(), 1000, false)
	of := func(feed string) []string {
		return []string{feed + " script list_script_refused 1000", feed + " script script_failed 1000"}
	}
	wantOpen(t, fx, "with the script", append(of("feed/ipv4:A_v4"), of("feed/ipv4:B_v4")...)...)
	got, _ := ReadFailures(fx.state)
	if len(got) != 4 || got[2].Code != "list_script_refused" || fmt.Sprintf("%v %s %s", got[2].Params, got[2].Feed, got[2].Group) != "map[script:gone.star slot:pre] B Abuse" {
		t.Errorf("failures %+v, want the slot, the script, the feed and its group", got)
	}
	setPreScript(fx, "", "B")
	fx.reply(t)
	must(t, fx, Request{Trigger: "scheduled", Feeds: []string{"ipv4:B_v4"}}, 2000, false)
	wantOpen(t, fx, "B without it", of("feed/ipv4:A_v4")...)
	setPreScript(fx, "")
	fx.reply(t)
	must(t, fx, Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}}, 3000, false)
	wantOpen(t, fx, "both without it")
}

// GIVEN a group whose name is reserved for a set of all Deny groups, so it cannot be published
// THEN an Update of the DNSBL alone, which builds no other set, leaves it open, and a whole one without the group closes it.
func TestAnIPSetsFailureStaysOverADNSBLUpdate(t *testing.T) {
	fx := newLoopFixture(t)
	group := groupOf(fx, "feeds/ipv4")
	group["name"] = "Deny_Aggregated"
	fx.reply(t)
	must(t, fx, manual(), 1000, false)
	want := "ip-set/Deny_Aggregated/ipv4 apply set_unpublishable 1000"
	wantOpen(t, fx, "with a name no table takes", want)
	must(t, fx, Request{Trigger: "manual", Scope: "dnsbl", Force: "none"}, 2000, false)
	wantOpen(t, fx, "after a DNSBL Update", want)
	group["name"] = "Abuse"
	fx.reply(t)
	must(t, fx, manual(), 3000, false)
	wantOpen(t, fx, "renamed")
}

// GIVEN a state an earlier version wrote THEN it loads, with no failure in the answer; what it kept for the metrics stays.
func TestAStateOfAnEarlierVersionLoads(t *testing.T) {
	fx := newLoopFixture(t)
	touch(t, filepath.Join(fx.state, updaterStateName),
		`{"pendingFeeds":["ipv4:A_v4"],"openFailures":[{"facility":"ip","item":"ip-set/Abuse/ipv4","stage":"download"}]}`)
	if got, err := ReadFailures(fx.state); err != nil || got == nil || len(got) != 0 {
		t.Errorf("failures %+v, %v; want an empty list", got, err)
	}
	if got := recordOf(t, fx.state).Open; len(got) != 1 {
		t.Errorf("the metrics' record %v, want its failure kept", got)
	}
	must(t, fx, manual(), 1000, false)
	wantOpen(t, fx, "after an Update")
	touch(t, filepath.Join(fx.state, updaterStateName), "{bad")
	if _, err := ReadFailures(fx.state); err == nil {
		t.Error("a damaged state gave no error")
	}
}

// The reasons of a download are words for a log: each has one code a client can act on.
func TestAReasonHasACode(t *testing.T) {
	t.Parallel()
	for reason, want := range map[string]string{"curl_incomplete": "curl_incomplete <nil>", "404 Not Found": "http_status 404",
		"Unknown Failure Code [599]": "http_status 599", "rsync exit 23": "rsync_failed <nil>", "not_a_code_of_the_list": "other <nil>", "anything else": "other <nil>", "": "other <nil>"} {
		if code, params := failureCode(reason, "other"); strings.TrimSpace(fmt.Sprintln(code, params["status"])) != want {
			t.Errorf("%q: %s %v, want %s", reason, code, params, want)
		}
	}
}

// The words of feedfetch that failureCode reads, each as often as its sources write it: one written anew there, in whichever place,
// must be looked at here, or its failures would lose their code unseen.
func TestTheWordsOfADownloadHaveTheirCodes(t *testing.T) {
	t.Parallel()
	want := map[string][]string{
		"http_status":          {"Unknown Failure Code [%d]"},
		"feed_host_unresolved": {"feed host did not resolve", "feed host did not resolve"},
		"feed_host_refused": {"feed host could not be pinned", "feed host is a bracketed IPv6 literal", "feed host is a non-canonical IP literal",
			"feed host is empty", "feed host is not a valid IDN name", "feed host is not a valid IDN name", "feed host is percent-encoded",
			"feed host resolves to a non-permitted address"},
		"feed_redirect_refused": {"feed redirect has no target", "feed redirect target could not be resolved", "feed redirect target is not an http(s) URL",
			"too many redirects"},
		"feed_source_invalid": {"feed ftp URL has a type suffix", "feed ftp URL names no file", "feed ftp credentials contain a control character",
			"feed ftp path contains a control character", "feed rsync URL holds a login, ?, # or an IPv6 address", "invalid feed URL"},
		"rsync_failed": {"rsync could not run: ", "rsync exit ", "rsync needs a Unix host", "rsync password is longer than 511 bytes", "rsync transfer timed out",
			"rsync user or password holds a line break or a NUL"},
		"local_feed_failed": {"local feed answered with ", "local feed body incomplete (%d of %d bytes)", "local feed changed during the check",
			"local feed could not be saved", "local feed could not be saved", "local feed could not be saved", "local feed read timed out",
			"local feed read timed out", "local feed read timed out"},
		"extraction_failed": {"asn extraction failed (gunzip exit %d)", "blacklist extraction failed (tar exit %d)", "bzip2 extraction failed (bzip2 exit %d)",
			"et processing failed (script exit 1)", "geoip extraction failed (tar exit %d)", "geoip zip extraction failed (tar exit %d)",
			"gzip extraction failed (gunzip exit %d)", "tar extraction failed (tar exit %d)", "top1m extraction failed (gunzip exit %d)",
			"top1m extraction failed (tar exit %d)", "top1m zip extraction failed (tar exit %d)", "xlsx extraction failed (script exit %d)"},
	}
	got := map[string][]string{}
	eachLiteral(t, "../feedfetch", func(_, text string) {
		if code, _ := failureCode(strings.ReplaceAll(text, "%d", "7"), ""); code != "" && code != text {
			got[code] = append(got[code], text)
		}
	})
	for _, code := range failureCodes {
		if slices.Sort(got[code]); !slices.Equal(got[code], want[code]) {
			t.Errorf("%s is the code of\n got  %q\n want %q", code, got[code], want[code])
		}
	}
}

// eachLiteral calls see with every string literal of the sources in dir but failureCodes', and the file that has it.
func eachLiteral(t *testing.T, dir string, see func(path, text string)) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no sources in %s: %v", dir, err)
	}
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if spec, ok := n.(*ast.ValueSpec); ok && spec.Names[0].Name == "failureCodes" {
				return false
			}
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				text, _ := strconv.Unquote(lit.Value)
				see(path, text)
			}
			return true
		})
	}
}

// What a run says about the feed's own failures and about those of runs that used the copy Core has: each is closed by its own kind.
func TestOnlyARunThatAsksTheSourceClosesADownload(t *testing.T) {
	t.Parallel()
	ip := feedstage.Feed{ID: "ipv6:A_v6", Kind: "ipv6", Name: "A_v6", Group: "G", Format: "auto", State: "enabled"}
	custom := feedstage.Feed{ID: "custom:ipv4:G", Kind: "ipv4", Name: "G_custom_v4", Group: "G", Custom: true}
	whois, asn := ip, ip
	whois.Format, asn.Format = "whois", "asn"
	category := feedstage.Feed{ID: "blacklist:ut1:ads", Kind: "dnsbl", Name: "UT1_ads", Format: "auto"}
	issue := &apply.Issue{Stage: "parse", Code: "ip_parse_failed"}
	unchanged, changed := feedstage.Change{Force: "none", Verdict: feedstage.VerdictUnchanged}, feedstage.Change{Force: "none", Verdict: feedstage.VerdictChanged}
	for name, tc := range map[string]struct {
		item   worklist.Item
		r      feedstage.Result
		issue  *apply.Issue
		source string // the failures of the download, "none" when the run did not ask the source
		copied int    // those of the copy Core has
	}{
		"downloaded":                      {worklist.Item{Feed: ip, Change: changed}, feedstage.Result{}, nil, "0", 0},
		"downloaded, not parsed":          {worklist.Item{Feed: ip, Change: changed}, feedstage.Result{SourceChanged: true}, issue, "1", 0},
		"downloaded the same, not parsed": {worklist.Item{Feed: ip, Change: changed}, feedstage.Result{SourceChanged: true, SameCopy: true}, issue, "0", 1},
		"answered 304, not parsed":        {worklist.Item{Feed: ip, Change: changed}, feedstage.Result{}, issue, "0", 1},
		"checked, not parsed":             {worklist.Item{Feed: ip, Change: unchanged, Checked: true}, feedstage.Result{}, issue, "0", 1},
		"checked, unchanged":              {worklist.Item{Feed: ip, Change: unchanged, Checked: true}, feedstage.Result{}, nil, "0", 0},
		"not checked":                     {worklist.Item{Feed: ip, Change: unchanged}, feedstage.Result{}, nil, "none", 0},
		"not checked, not parsed":         {worklist.Item{Feed: ip, Change: unchanged}, feedstage.Result{}, issue, "none", 1},
		"a Reload that fails":             {worklist.Item{Feed: ip, Change: feedstage.Change{Force: "parse"}}, feedstage.Result{}, issue, "none", 1},
		"a Reload that had to download, and failed": {worklist.Item{Feed: ip, Change: feedstage.Change{Force: "parse"}},
			feedstage.Result{Disposition: "failed", Stage: "fetch", Reason: "404 Not Found"},
			&apply.Issue{Stage: "download", Code: "404 Not Found"}, "1", 0},
		"a Reload whose names do not resolve": {worklist.Item{Feed: whois, Change: feedstage.Change{Force: "parse"}},
			feedstage.Result{Disposition: "failed", Stage: "whois", Reason: "whois_failed"}, &apply.Issue{Stage: "download", Code: "whois_failed"}, "1", 0},
		"a Reload that cannot read its copy": {worklist.Item{Feed: ip, Change: feedstage.Change{Force: "parse"}},
			feedstage.Result{Disposition: "failed", Stage: "fetch", Reason: "baseline_unavailable"},
			&apply.Issue{Stage: "download", Code: "baseline_unavailable"}, "none", 1},
		"a Reload that downloads": {worklist.Item{Feed: ip, Change: feedstage.Change{Force: "parse"}}, feedstage.Result{SourceChanged: true}, nil, "0", 0},
		"past the retry cap":      {worklist.Item{Feed: ip, Change: unchanged, Checked: true, Outcome: worklist.OutcomeRetryCapReach}, feedstage.Result{}, nil, "none", 0},
		"stopped for its set": {worklist.Item{Feed: ip, Stopped: "credential_missing", Outcome: worklist.OutcomeRetryCapReach}, feedstage.Result{},
			&apply.Issue{Stage: "download", Code: "credential_missing"}, "1", 0},
		"a custom list":                     {worklist.Item{Feed: custom, Change: unchanged}, feedstage.Result{}, nil, "0", 0},
		"a whois list":                      {worklist.Item{Feed: whois, Change: unchanged}, feedstage.Result{}, nil, "0", 0},
		"an ASN list":                       {worklist.Item{Feed: asn, Change: unchanged}, feedstage.Result{}, nil, "0", 0},
		"a list set to Never, parsed again": {worklist.Item{Feed: ip, Change: changed}, feedstage.Result{Kept: true}, issue, "none", 1},
		"a whois list set to Never":         {worklist.Item{Feed: whois, Change: unchanged}, feedstage.Result{Kept: true}, nil, "none", 0},
		"a custom list set to Never":        {worklist.Item{Feed: custom, Change: unchanged}, feedstage.Result{Kept: true}, nil, "none", 0},
		"a category, not parsed":            {worklist.Item{Feed: category, Change: changed}, feedstage.Result{SourceChanged: true}, issue, "1", 0},
		"a custom list, not parsed":         {worklist.Item{Feed: custom, Change: feedstage.Change{Force: "none"}}, feedstage.Result{SourceChanged: true}, issue, "1", 0},
	} {
		u := &updater{}
		u.didFeed(tc.item, tc.r, tc.issue)
		found, ok := u.works["feed/"+tc.item.Feed.ID]
		source := "none"
		if ok {
			source = strconv.Itoa(len(found))
		}
		if copied := len(u.works["reload/"+tc.item.Feed.ID]); source != tc.source || copied != tc.copied {
			t.Errorf("%s: source %s, copy %d; want %s and %d", name, source, copied, tc.source, tc.copied)
		}
	}
	for _, tc := range []struct {
		feed feedstage.Feed
		want string
	}{{ip, "A|G|"}, {custom, "|G|"}, {category, "UT1_ads||ut1"}} {
		f := feedFailure(tc.feed, *issue)
		if got := f.Feed + "|" + f.Group + "|" + f.Provider; got != tc.want || f.Resource != "feed/"+tc.feed.ID {
			t.Errorf("%s: resource %s, names %s; want %s", tc.feed.ID, f.Resource, got, tc.want)
		}
	}
}

// notCodes are the words of the sources below that look like a code and are none, and feed_files_removed, whose feed has left the
// settings, so it is never open.
var notCodes = []string{"not_applied", "asn_shell", "rank_domain", "normalized_unchanged", "alias_only", "iso_code", "ip_parse_error", "dnsbl_parse_error",
	"nxdomain_log", "nodata_log", "dnsbl_psl", "feed_files_removed"}

// Every code the sources of an Update name is in failureCodes, which names no other, and the protocol document explains each.
func TestTheListOfCodesIsComplete(t *testing.T) {
	t.Parallel()
	code := regexp.MustCompile(`^[a-z0-9]+(_[a-z0-9]+)+$`)
	named := map[string]string{"cancelled": ""}
	for _, dir := range []string{".", "feedstage", "worklist", "../feedfetch"} {
		eachLiteral(t, dir, func(path, text string) {
			if code.MatchString(text) && !slices.Contains(notCodes, text) {
				named[text] = path
			}
		})
	}
	for text, path := range named {
		if !slices.Contains(failureCodes, text) {
			t.Errorf("%s names the code %q, which is not in failureCodes (or is no code: then in notCodes)", path, text)
		}
	}
	doc, err := os.ReadFile("../../../docs/misc/core-api-protocol.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, _ := strings.Cut(string(doc), "\n### GetUpdateFailures\n")
	section, _, _ = strings.Cut(section, "\n### ")
	documented := []string{}
	for _, row := range regexp.MustCompile("(?m)^\\| `([a-z0-9_]+)` \\| [a-z, ]+ \\| .+ \\|$").FindAllStringSubmatch(section, -1) {
		documented = append(documented, row[1])
	}
	for _, text := range failureCodes {
		if _, ok := named[text]; !ok {
			t.Errorf("no source names the code %q", text)
		}
		if !slices.Contains(documented, text) {
			t.Errorf("the protocol document does not explain the code %q", text)
		}
	}
	for _, text := range documented {
		if !slices.Contains(failureCodes, text) {
			t.Errorf("the protocol document explains %q, which is no code", text)
		}
	}
	if len(failureCodes) == 0 {
		t.Error("no code is listed")
	}
}

package update

import (
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedplan"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
)

// What an Update with shared feeds (issue #6119) tells of its lists, and to whom.

// listScript has the loop of fx know the list script name, which does body.
func (fx *loopFixture) listScript(t *testing.T, name, body string) {
	t.Helper()
	dir := filepath.Join(fx.root, "scripts")
	mkdirs(t, dir)
	fx.scriptDirs = []string{dir}
	script(t, filepath.Join(dir, name), body)
}

// GIVEN a variant that is never updated, with the address of its feed and a pre-script of its own
// WHEN a group takes it in place of its feed THEN its list is what its script makes of the feed's saved copy: no later check would.
func TestAVariantThatIsNeverUpdatedRunsItsOwnScript(t *testing.T) {
	t.Parallel()
	fx := sharedFixture(t)
	fx.listScript(t, "ip_pre_x.sh", "echo 93.184.240.1 > \"$1\"")
	touch(t, filepath.Join(fx.src, "A.txt"), "93.184.250.1\n")
	a := rows(fx.settings["feeds/ipv4"]["feeds"])[0]
	variant := fx.variantOf(t, "", map[string]any{"updateFrequency": "Never", "url": a["url"], "preScript": "ip_pre_x.sh"})
	rows(fx.group("ipv4")["entries"])[0]["ref"] = variant["id"]
	fx.reply(t)
	fx.mustRun(t, Request{Trigger: "apply"})
	fx.wantMembers(t, "with the variant", "ip-set/Abuse/ipv4", "93.184.217.1", "93.184.240.1")
	if got := fx.published(t, "original", variant["id"].(string)+".orig"); got != "93.184.216.1" {
		t.Errorf("the saved copy = %q, want that of the feed: nothing is downloaded", got)
	}
}

// Scenario Outline: what a variant that takes the place of its feed starts with; the sources of both have changed since
func TestWhatAVariantStartsWith(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, state, script, own, want string }{
		{name: "on, with its own address: the list of the feed, until it is due", state: "enabled", own: "V", want: "93.184.216.1"},
		{name: "on Hold, with a script of its own: what that makes of the saved copy", state: "hold", script: "ip_pre_x.sh", own: "A", want: "93.184.240.1"},
		{name: "on Hold, with both: the list of the feed, as its script is made for the other address", state: "hold", script: "ip_pre_x.sh", own: "V", want: "93.184.216.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := sharedFixture(t)
			fx.listScript(t, "ip_pre_x.sh", "echo 93.184.240.1 > \"$1\"")
			touch(t, filepath.Join(fx.src, "A.txt"), "93.184.250.1\n")
			variant := fx.variantOf(t, "93.184.230.1\n", map[string]any{"state": tc.state, "preScript": tc.script, "url": "file://" + filepath.Join(fx.src, tc.own+".txt")})
			rows(fx.group("ipv4")["entries"])[0]["ref"] = variant["id"]
			fx.reply(t)
			fx.mustRun(t, Request{Trigger: "apply"})
			want := []string{tc.want, "93.184.217.1"}
			slices.Sort(want)
			fx.wantMembers(t, "with the variant", "ip-set/Abuse/ipv4", want...)
			wantOpen(t, fx, "with the variant")
		})
	}
}

// GIVEN a Custom Source with a name, whose pre-script failed on a Reload WHEN it is due and the name has the address of before
// THEN the script runs again: its failure stays open while it fails, and closes once it works.
func TestTheScriptOfADueCustomSourceRunsThoughItsNamesAreUnchanged(t *testing.T) {
	old := loopLookup
	t.Cleanup(func() { loopLookup = old })
	loopLookup = answersWith("93.184.220.1")
	fx := newLoopFixture(t)
	fx.group("ipv4")["customList"] = "one.example"
	fx.useShared(t)
	fx.listScript(t, "ip_pre_x.sh", "true")
	rows(fx.settings["feeds/ipv4"]["feeds"])[2]["preScript"] = "ip_pre_x.sh"
	fx.reply(t)
	fx.mustRun(t, manual())
	wantOpen(t, fx, "at first")
	fx.listScript(t, "ip_pre_x.sh", "exit 1")
	fx.mustRun(t, Request{Trigger: "manual", Scope: "both", Force: "parse"})
	due := scheduled("ipv4:" + feedID("ipv4", "Abuse_custom"))
	for _, when := range []string{"after the Reload", "after the check"} {
		if got := openCodes(t, fx); !slices.Equal(got, []string{"script_failed"}) {
			t.Fatalf("%s: open = %q, want the failed script", when, got)
		}
		fx.mustRun(t, due)
	}
	fx.listScript(t, "ip_pre_x.sh", "true")
	fx.mustRun(t, due)
	wantOpen(t, fx, "once it works")
	ran := filepath.Join(fx.root, "ran")
	fx.listScript(t, "ip_post_x.sh", "touch "+ran)
	source := rows(fx.settings["feeds/ipv4"]["feeds"])[2]
	source["preScript"], source["postScript"] = "", "ip_post_x.sh"
	fx.reply(t)
	fx.mustRun(t, manual())
	_ = os.Remove(ran)
	fx.mustRun(t, due)
	if !exists(ran) {
		t.Error("its post-script did not run")
	}
}

// GIVEN a DNSBL feed with new content whose Update was cut off, or whose apply failed, after the parse
// WHEN the next Update applies it THEN the post hook is told of its group, and that of the Update after it of none.
func TestThePostHookIsToldOfTheGroupsOfAnUpdateThatWasCutOff(t *testing.T) {
	for _, exit := range []string{"", "1"} {
		fx := sharedFixture(t)
		touch(t, filepath.Join(fx.src, "D.txt"), "other.example\n")
		due := scheduled("dnsbl:" + feedID("dnsbl", "D"))
		if exit == "" {
			fx.cut(t, due, "publish-dnsbl")
		} else {
			touch(t, filepath.Join(fx.applyDir, "exit"), exit)
			if _, err := fx.run(t, due); err == nil {
				t.Fatal("the Update did not fail")
			}
			lose(t, filepath.Join(fx.applyDir, "exit"))
		}
		fx.mustRun(t, Request{Trigger: "manual", Scope: "ip", Force: "none"}) // which has no part in it
		fx.settings["ingest"]["packageDisabled"] = true
		fx.reply(t)
		fx.mustRun(t, Request{Trigger: "apply"}) // takes all down, and runs no post hook
		fx.settings["ingest"]["packageDisabled"] = false
		fx.reply(t)
		for _, want := range []bool{true, false} {
			fx.mustRun(t, Request{Trigger: "apply"})
			dnsbl, _ := fx.request(t)["dnsbl"].(map[string]any)
			groups, _ := dnsbl["groups"].([]any)
			if len(groups) != 1 || (groups[0].(map[string]any)["changed"] == true) != want {
				t.Errorf("exit %q: the groups = %v, want changed %t", exit, groups, want)
			}
		}
	}
}

// GIVEN nothing that is due WHEN the DNSBL manifest is gone THEN a scheduled Update makes it again.
func TestALostManifestOfSharedFeedsIsMadeAgain(t *testing.T) {
	t.Parallel()
	fx := sharedFixture(t)
	if err := fx.storeOf().Remove(dnsbl.ManifestID); err != nil {
		t.Fatal(err)
	}
	fx.mustRun(t, scheduled())
	if _, err := fx.storeOf().Get(dnsbl.ManifestID, nil); err != nil {
		t.Errorf("the manifest = %v, want it made again", err)
	}
}

// Scenario (#4986): a DNSBL snapshot that pfB-DNS cannot load is built again by the next scheduled Update, with no feed due.
func TestADamagedSnapshotIsMadeAgain(t *testing.T) {
	t.Parallel()
	fx := sharedFixture(t)
	path := filepath.Join(fx.state, "dnsbl.snapshot")
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, good[:len(good)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	fx.mustRun(t, scheduled())
	if err := decider.CheckSnapshot(path); err != nil {
		t.Errorf("the damaged snapshot is still there: %v", err)
	}
}

// GIVEN a feed on Hold and one that is not WHEN both are due THEN the schedule is told of both, and that the second alone was checked.
// A forced download that reaches the feeds on Hold downloads the first too.
func TestTheScheduleIsToldOfEachDueFeed(t *testing.T) {
	t.Parallel()
	fx := sharedFixture(t)
	rows(fx.settings["feeds/ipv4"]["feeds"])[0]["state"] = "hold"
	fx.reply(t)
	touch(t, filepath.Join(fx.src, "A.txt"), "93.184.250.1\n")
	a, b := "ipv4:"+feedID("ipv4", "A"), "ipv4:"+feedID("ipv4", "B")
	res, err := fx.run(t, scheduled(a, b))
	if want := map[string]string{a: feedplan.Done, b: feedplan.Done}; err != nil || !maps.Equal(res.Outcomes, want) || !slices.Equal(res.Checked, []string{b}) {
		t.Errorf("the Update = %+v, %v; want outcomes %v and B checked", res, err, want)
	}
	fx.wantMembers(t, "on Hold", "ip-set/Abuse/ipv4", "93.184.216.1", "93.184.217.1")
	fx.mustRun(t, Request{Trigger: "manual", Scope: "both", Force: "download"})
	fx.wantMembers(t, "a forced download", "ip-set/Abuse/ipv4", "93.184.216.1", "93.184.217.1")
	fx.mustRun(t, Request{Trigger: "manual", Scope: "both", Force: "download", Reach: "feeds"})
	fx.wantMembers(t, "one that reaches it", "ip-set/Abuse/ipv4", "93.184.217.1", "93.184.250.1")
}

// GIVEN a folder of the lists that cannot be recovered THEN each feed in it has a failure that says so.
func TestAFolderThatCannotBeRecoveredIsAFailureOfItsFeeds(t *testing.T) {
	t.Parallel()
	fx := sharedFixture(t)
	original := filepath.Join(fx.db, "original")
	if err := os.Rename(original, original+"2"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(original+"2", original); err != nil {
		t.Fatal(err)
	}
	_, _ = fx.run(t, manual())
	if got := openCodes(t, fx); !slices.Equal(got, []string{"feed_folder_unrecoverable", "feed_folder_unrecoverable"}) {
		t.Errorf("open = %q, want one failure of each IPv4 feed", got)
	}
}

// Scenario: what fails on a new download stays open until the source has a better one
// GIVEN a feed whose source has a page in place of its list
// THEN the failure is of the parse and says how many lines could not be read; a Reload of the copy of before, which works, leaves it open,
// and so does no later good download.
func TestAFailedParseOfANewDownloadOutlivesAReload(t *testing.T) {
	t.Parallel()
	fx := sharedFixture(t)
	touch(t, filepath.Join(fx.src, "A.txt"), "no list\nat all\n")
	due := scheduled("ipv4:" + feedID("ipv4", "A"))
	fx.mustRun(t, due)
	fx.mustRun(t, Request{Trigger: "manual", Scope: "both", Force: "parse"})
	open := readUpdaterState(fx.state).OpenWork
	if len(open) != 1 || open[0].Work != "feed/ipv4:"+feedID("ipv4", "A") || open[0].Stage != "parse" || open[0].Code != "no_usable_entry" ||
		!reflect.DeepEqual(open[0].Params, map[string]any{"lines": 2.0, "skipped": 0.0}) {
		t.Fatalf("open = %+v, want the parse of the new download, with its lines", open)
	}
	touch(t, filepath.Join(fx.src, "A.txt"), "93.184.216.3\n")
	fx.mustRun(t, due)
	wantOpen(t, fx, "after a good download")
}

// GIVEN a page in place of a list, and the setting that wants a script for it THEN the failure names what the download is.
func TestAFailureNamesWhatTheDownloadIs(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	fx.settings["ingest"]["requireConverterScripts"] = true
	touch(t, filepath.Join(fx.src, "A.txt"), "<!DOCTYPE html>\n<html><body>93.184.216.1</body></html>\n")
	fx.useShared(t)
	fx.mustRun(t, manual())
	open := readUpdaterState(fx.state).OpenWork
	if len(open) != 1 || open[0].Code != "converter_script_needed" || !reflect.DeepEqual(open[0].Params, map[string]any{"kind": "html"}) {
		t.Errorf("open = %+v, want the kind of the download", open)
	}
}

// GIVEN a CSV list that has a shipped script, and a feed without one THEN the failure names the script, also with that setting off.
func TestAFailureNamesTheScriptOfACSVList(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	fx.settings["ingest"]["requireConverterScripts"] = false
	touch(t, filepath.Join(fx.src, "D.txt"), "domain, category, score\na.example.com,1,99\n")
	fx.useShared(t)
	fx.mustRun(t, manual())
	open := readUpdaterState(fx.state).OpenWork
	if len(open) != 1 || open[0].Code != "converter_script_needed" ||
		!reflect.DeepEqual(open[0].Params, map[string]any{"kind": "csv", "script": "dnsbl_pre_pfB_ET_IQRisk.star"}) {
		t.Errorf("open = %+v, want the format and the script", open)
	}
}

// GIVEN an AS number in a group WHEN the ASN data is new and nothing is due THEN the quarter hour takes its networks.
func TestTheQuarterHourTakesNewASNData(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	fx.asns(t, "7")
	fx.group("ipv4")["feeds"] = []any{map[string]any{"header": "Example", "state": "enabled", "format": "asn", "url": "AS64500"}}
	fx.useShared(t)
	fx.mustRun(t, manual())
	if fx.missing(t) {
		t.Fatal("something is owed without new data")
	}
	fx.asns(t, "18")
	if !fx.missing(t) {
		t.Error("the new data is not owed")
	}
	fx.mustRun(t, Request{Trigger: "retry"})
	fx.wantMembers(t, "with new data", "ip-set/Abuse/ipv4", "93.184.230.18")
}

// The failure of a list has the name that the settings give it, though that ends as a family's lists do, and a category's has its provider;
// what the build finds in a list is a failure of it too.
func TestTheFailureOfAListNamesIt(t *testing.T) {
	t.Parallel()
	feed := &feedset.List{Kind: "ipv4", Stem: "x", Name: "X_v4", Origin: feedset.Download}
	category := &feedset.List{Kind: "dnsbl", Stem: "category-ut1-games", Name: "UT1_games", Origin: feedset.Category, Ref: "ut1/games"}
	set := feedset.Set{Lists: []*feedset.List{feed, category}, Groups: []feedset.Group{{Name: "G", Uses: []feedset.Use{{List: feed}}}, {Name: "H", Uses: []feedset.Use{{List: category}}}}}
	if f := listFailure(set, feed, apply.Issue{Code: "http_status"}); f.Feed != "X_v4" || f.Group != "G" || f.Provider != "" {
		t.Errorf("the feed's failure = %+v", f)
	}
	if f := listFailure(set, category, apply.Issue{Code: "category_not_in_data"}); f.Feed != "UT1_games" || f.Group != "H" || f.Provider != "ut1" {
		t.Errorf("the category's failure = %+v", f)
	}
	u := &updater{shared: sharedLists{set: set}}
	if got := u.buildFailures([]apply.Issue{{Resource: "feed/dnsbl:UT1_games", Code: "regex_feed_heavy"}}); len(got) != 1 || got[0].Group != "H" || got[0].Provider != "ut1" {
		t.Errorf("the build's failure = %+v", got)
	}
}

// The stage of the lists has every setting that a parse reads, but the CIDR limit, which is a step of the groups, and the ICANN TLDs.
func TestTheStageOfTheListsHasTheSettingsOfTheParse(t *testing.T) {
	t.Parallel()
	var ip, names strings.Builder
	for _, on := range []bool{true, false} {
		mode := map[bool]string{true: "strict", false: "tolerant"}[on]
		u := &updater{ipParseLog: &ip, dnsblParseLog: &names, snap: map[string]map[string]any{"dns": {"regexCap": on},
			"ingest": {"reservedFilter": on, "dnsblIp": on, "dnsblParseMode": mode, "requireConverterScripts": on}}}
		fetcher := &feedfetch.Fetcher{}
		s := u.listStage(fetcher)
		if s.ReservedFilter != on || s.DNSBLIP != on || s.ParseMode != feedparse.ParseMode(mode) || s.RegexCap != on || s.ConverterScripts != on {
			t.Errorf("with every setting %t: %+v", on, s)
		}
		if s.Fetcher != fetcher || s.ParseErrors["ipv4"] != &ip || s.ParseErrors["ipv6"] != &ip || s.ParseErrors["dnsbl"] != &names {
			t.Errorf("the fetcher or the parse logs are others: %+v", s)
		}
	}
}

package worklist

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/digest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedstage"
)

// Issue #5909: an apply also parses the feeds whose parse settings differ from those their list was made with.

// scheduledOrKept are the feeds an Update may ask for again at their schedule, and those it may not.
var scheduledOrKept = map[string]func(f *fixture){"scheduled": func(*fixture) {}, "Never": keptBy["Never"], "Hold": keptBy["Hold"]}

// saved is a download that each setting below makes another list of.
const saved = "1.2.3.4\n5.0.0.0/8\n"

// madeFixture is a fixture whose list a Reload made from saved, with the list scripts a and b at hand; script selects the pre-script.
func madeFixture(t *testing.T, keep func(f *fixture)) (f *fixture, requests func() int32) {
	t.Helper()
	f, hits, down := keptFixture(t, keep)
	f.down = down
	f.stage.Config = feedstage.Config{Suppression: true}
	dir := t.TempDir()
	f.stage.Paths.ScriptDirs = []string{dir}
	for name, entry := range map[string]string{"a": "7.7.7.1", "b": "7.7.7.2"} {
		writeFile(t, filepath.Join(dir, "ip_pre_"+name+".star"), "def transform(text, family):\n    return [\""+entry+"\"]\n")
	}
	writeFile(t, f.path(".orig"), saved)
	writeFile(t, f.path(".orig.xxhash128"), digest.Bytes([]byte(saved)))
	return f, hits.Load
}

func (f *fixture) script(slot, name string) { f.row()[slot] = name }

func (f *fixture) reload(t *testing.T) string {
	t.Helper()
	f.update(t, Input{Trigger: "manual", Scope: "ip", Force: "parse"})
	made, err := os.ReadFile(f.path(".parsed.ip"))
	if err != nil {
		t.Fatal(err)
	}
	return string(made)
}

// Scenario Outline: a changed parse setting takes effect at the next apply, and at the next manual Update of a feed that is not downloaded again
// GIVEN a feed with its list and its saved download, whose source has another list by now
// WHEN a setting its list was made with changes, and that Update runs
// THEN the list is what a Reload makes with the new setting, and the source is not asked;
// WHEN the Update runs again THEN the feed is not parsed again.
func TestAnApplyFollowsAChangedParseSetting(t *testing.T) {
	t.Parallel()
	changes := map[string]struct{ before, change func(f *fixture) }{
		"the list's CIDR limit":   {nil, func(f *fixture) { f.group["suppressionCidr"] = int64(16) }},
		"the IP tab's CIDR limit": {nil, func(f *fixture) { f.stage.Config.FloorV4 = 16 }},
		"Suppression":             {func(f *fixture) { f.group["suppressionCidr"] = int64(16) }, func(f *fixture) { f.stage.Config.Suppression = false }},
		"the CIDR limit beside a script": {func(f *fixture) { f.script("postScript", "ip_post_a.sh") },
			func(f *fixture) { f.group["suppressionCidr"] = int64(16) }},
	}
	for kept, keep := range scheduledOrKept {
		updates := map[string]Input{"apply": {Trigger: "apply"}}
		if kept != "scheduled" { // a plain Update asks the source of a scheduled feed that has a changed setting only when it checks it
			updates["manual"] = Input{Trigger: "manual", Scope: "both", Force: "none"}
		}
		for what, c := range changes {
			for trigger, in := range updates {
				t.Run(kept+", "+what+", "+trigger, func(t *testing.T) {
					t.Parallel()
					f, requests := madeFixture(t, keep)
					writeExecutable(t, filepath.Join(f.stage.Paths.ScriptDirs[0], "ip_post_a.sh"), "#!/bin/sh\nexit 0\n")
					if c.before != nil {
						c.before(f)
					}
					before := f.reload(t)

					c.change(f)
					plan, results := f.update(t, in)
					if len(results) != 1 || results[0].Disposition != "reparsed" || requests() != 0 || len(plan.PendingFeeds) != 0 {
						t.Errorf("expected the feed parsed again without a request and not pending, actual %+v after %d, pending %q",
							results, requests(), plan.PendingFeeds)
					}
					after, err := os.ReadFile(f.path(".parsed.ip"))
					if err != nil {
						t.Fatal(err)
					}
					if want := f.reload(t); string(after) != want || want == before {
						t.Errorf("expected the list %q in place of %q, actual %q", want, before, after)
					}

					if trigger == "apply" {
						if again := build(t, f.input(in)); len(again.Items) != 0 {
							t.Errorf("a second apply: expected no feed, actual %+v", again.Items)
						}
					}
				})
			}
		}
	}
}

func writeExecutable(t *testing.T, path, content string) {
	t.Helper()
	writeFile(t, path, content)
	if err := os.Chmod(path, 0o755); err != nil {
		t.Fatal(err)
	}
}

// Scenario Outline: a list script that does not exist is selected, as an HA receive can do
// GIVEN a feed whose list was made as its settings say, but for that script
// WHEN applies run THEN none parses the feed or asks its source, and its list stays; WHEN a setting changed too THEN the next one parses it.
func TestAnApplyParsesNoFeedForARefusedScriptAlone(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ slot, script, other string }{
		"a pre-script":                      {"preScript", "ip_pre_gone.star", ""},
		"a post-script":                     {"postScript", "ip_post_gone.sh", ""},
		"a post-script beside a pre-script": {"postScript", "ip_post_gone.sh", "ip_pre_a.star"},
	} {
		for kept, keep := range scheduledOrKept {
			t.Run(kept+", "+name, func(t *testing.T) {
				t.Parallel()
				f, requests := madeFixture(t, keep)
				f.row()["preScript"] = tc.other
				made := f.reload(t)
				f.script(tc.slot, tc.script)
				for range 2 {
					f.nextUpdate()
					if _, results := f.update(t, Input{Trigger: "apply"}); len(results) != 0 || requests() != 0 {
						t.Errorf("expected nothing parsed or asked, actual %+v after %d requests", results, requests())
					}
				}
				f.wantList(t, name, made)
				if tc.slot == "preScript" { // without it there is no parse, whatever changed
					return
				}
				f.group["suppressionCidr"] = int64(16)
				for _, want := range []int{1, 0} {
					if _, results := f.update(t, Input{Trigger: "apply"}); len(results) != want || requests() != 0 {
						t.Errorf("a changed setting: expected %d parses, actual %+v after %d requests", want, results, requests())
					}
				}
			})
		}
	}
}

// Scenario: the record of an earlier version for a list that a script made is empty
// WHEN an apply runs THEN the feed is parsed once from its saved download, also when the normalized copy of that is gone;
// WHEN the next one runs THEN it is not.
func TestAnApplyParsesAListWithAnEmptyRecordOnce(t *testing.T) {
	t.Parallel()
	for kept, keep := range scheduledOrKept {
		for _, normalized := range []bool{true, false} {
			f, requests := madeFixture(t, keep)
			f.script("preScript", "ip_pre_a.star")
			f.reload(t)
			writeFile(t, f.path(".parsed.src.xxhash128"), "")
			if !normalized {
				if err := os.Remove(f.path(".norm")); err != nil {
					t.Fatal(err)
				}
			}
			for _, want := range []int{1, 0} {
				if _, results := f.update(t, Input{Trigger: "apply"}); len(results) != want || want == 1 && results[0].Disposition != "reparsed" || requests() != 0 {
					t.Errorf("%s, normalized copy %v: expected %d parses, actual %+v after %d requests", kept, normalized, want, results, requests())
				}
			}
		}
	}
}

// WHEN the credential set of such a feed has no value THEN an apply still parses its saved download, which needs none, also when the feed is
// pending, which goes on waiting for the value.
func TestAnApplyParsesAFeedWhoseCredentialIsMissing(t *testing.T) {
	t.Parallel()
	for _, pending := range [][]string{nil, {"ipv4:A_v4"}} {
		f, requests := madeFixture(t, scheduledOrKept["scheduled"])
		f.withSet(Input{}, "") // the feed's source, before it is downloaded
		f.reload(t)
		f.group["suppressionCidr"] = int64(16)
		in := f.input(Input{Trigger: "apply", PendingFeeds: pending})
		in.Settings["credentials"] = credentialSets("")
		plan := build(t, in)
		if len(plan.Items) != 1+len(pending) || plan.Items[0].Stopped != "" || !slices.Equal(plan.PendingFeeds, pending) {
			t.Fatalf("pending %q: expected the feed parsed again and as pending as before, actual %+v, pending %q", pending, plan.Items, plan.PendingFeeds)
		}
		if r := f.stage.Run(t.Context(), plan.Items[0].Feed, plan.Items[0].Change); r.Disposition != "reparsed" || requests() != 0 {
			t.Errorf("pending %q: expected the feed parsed again, actual %+v after %d requests", pending, r, requests())
		}
	}
}

// Scenario Outline: a feed is pending from an earlier Update, whose apply failed (issue #6095)
// GIVEN such a feed with its list and its saved download, and a setting that changed since
// WHEN an Update that does what an apply does runs and the source does not answer THEN the list is what a Reload makes with the new setting;
// WHEN the source answers THEN it is asked once, and its list is taken; WHEN the feed is past the retry cap THEN it is not asked, also when due.
func TestAPendingFeedFollowsItsChangedSetting(t *testing.T) {
	t.Parallel()
	for name, in := range appliesToo {
		for _, down := range []bool{true, false} {
			f, requests := madeFixture(t, scheduledOrKept["scheduled"])
			f.reload(t)
			f.group["suppressionCidr"] = int64(16)
			f.down.Store(down)
			in.PendingFeeds = []string{"ipv4:A_v4"}
			_, results := f.update(t, in)
			if len(results) != 1 || (results[0].Disposition == "failed") != down || present(f.path(".fail")) != down || requests() != 1 {
				t.Errorf("%s, the source does not answer %v: actual %+v after %d requests, a fail marker %v", name, down, results, requests(), present(f.path(".fail")))
			}
			f.wantList(t, name, map[bool]string{true: "1.2.3.4\n5.0.0.0/32\n", false: "5.6.7.8\n"}[down])
		}
		f, requests := madeFixture(t, scheduledOrKept["scheduled"])
		f.reload(t)
		f.group["suppressionCidr"] = int64(16)
		in.SkipFeed, in.Failures = 1, map[string]int{"A_v4": 1}
		if in.Trigger == "scheduled" {
			in.Feeds = in.PendingFeeds
		}
		if f.update(t, in); requests() != 0 {
			t.Errorf("%s, past the retry cap: %d requests, want none", name, requests())
		}
		f.wantList(t, name+", past the retry cap", "1.2.3.4\n5.0.0.0/32\n")
	}
}

// WHEN the new download of such a feed holds no address, so that its last list stays THEN that list follows the setting too, and once more nothing
// changes when the same download comes again.
func TestAnEmptyDownloadDoesNotKeepAChangedSettingOut(t *testing.T) {
	t.Parallel()
	f, _ := madeFixture(t, scheduledOrKept["scheduled"])
	srv := servedBodies(t, map[string]string{"/list": "0.0.0.0\n"})
	f.setURL(remoteURL(srv) + "/list")
	f.reload(t)
	f.group["suppressionCidr"] = int64(16)
	for _, want := range []string{"empty", "empty"} {
		_, results := f.update(t, Input{Trigger: "manual", Scope: "both", Force: "download"})
		if len(results) != 1 || results[0].Disposition != want {
			t.Errorf("expected one %s run, actual %+v", want, results)
		}
		f.wantList(t, "the empty download", "1.2.3.4\n5.0.0.0/32\n")
	}
}

// appliesToo are the Updates that do what an apply does.
var appliesToo = map[string]Input{
	"an apply":                         {Trigger: "apply"},
	"a scheduled Update, change waits": {Trigger: "scheduled", ChangeWaits: true},
	"a retry, an apply owed":           {Trigger: "retry", ApplyOwed: true},
}

// Scenario Outline: a setting of a feed changed, and a manual Update cannot download the feed, or leaves it out (issue #6095)
// GIVEN a feed with its list and its saved download, whose source does not answer, or whose credential set has no value
// WHEN a manual Update of both scopes or of the feed's own runs THEN the list is what a Reload makes with the new setting;
// WHEN one of the other scope runs THEN the list stays.
func TestAManualUpdateFollowsAChangedSettingWithoutADownload(t *testing.T) {
	t.Parallel()
	const old, limited = "1.2.3.4\n5.0.0.0/8\n", "1.2.3.4\n5.0.0.0/32\n"
	for kept, keep := range scheduledOrKept {
		for _, force := range []string{"none", "download", "both", "all feeds"} {
			for _, scope := range []string{"both", "ip", "dnsbl"} {
				for _, why := range []string{"pending", "a failed download", "no credential"} {
					t.Run(kept+", "+force+", "+scope+", "+why, func(t *testing.T) {
						t.Parallel()
						f, requests := madeFixture(t, keep)
						in := Input{Trigger: "manual", Scope: scope, Force: force}
						if force == "all feeds" {
							in = allFeeds(scope, "download")
						}
						if why == "no credential" {
							f.withSet(Input{}, "") // the feed's source, before it is downloaded
						}
						f.reload(t)
						f.group["suppressionCidr"] = int64(16)
						f.down.Store(true)
						switch why {
						case "pending":
							in.PendingFeeds = []string{"ipv4:A_v4"}
						case "a failed download":
							writeFile(t, f.path(".fail"), "")
						}
						in = f.input(in)
						in.Stages["dnsbl"] = f.stage
						in.Settings["credentials"] = credentialSets("")
						for _, item := range build(t, in).Items {
							if item.Stopped == "" {
								f.stage.Run(t.Context(), item.Feed, item.Change)
							}
						}
						want := limited
						if scope == "dnsbl" {
							want = old
						}
						if f.wantList(t, why, want); requests() > 1 || why == "no credential" && requests() != 0 {
							t.Errorf("%d requests, want one at most, and none without the credential", requests())
						}
					})
				}
			}
		}
	}
}

// Scenario Outline: the pre-script that made a feed's list is deleted
// WHEN applies run THEN none runs the feed, which keeps its list, and each reports the script as one that cannot run;
// WHEN the script is back THEN nothing is reported.
func TestAnApplyKeepsTheListOfADeletedPreScript(t *testing.T) {
	t.Parallel()
	for kept, keep := range scheduledOrKept {
		t.Run(kept, func(t *testing.T) {
			t.Parallel()
			f, requests := madeFixture(t, keep)
			f.script("preScript", "ip_pre_a.star")
			made := f.reload(t)
			script := filepath.Join(f.stage.Paths.ScriptDirs[0], "ip_pre_a.star")
			if err := os.Rename(script, script+".gone"); err != nil {
				t.Fatal(err)
			}
			for _, refused := range []int{1, 1, 0} {
				if refused == 0 {
					if err := os.Rename(script+".gone", script); err != nil {
						t.Fatal(err)
					}
				}
				plan, results := f.update(t, Input{Trigger: "apply"})
				if len(plan.Refused) != refused || len(results) != 0 || requests() != 0 || len(plan.PendingFeeds) != 0 {
					t.Errorf("expected %d scripts reported and nothing run, actual %+v, %+v after %d requests, pending %q",
						refused, plan.Refused, results, requests(), plan.PendingFeeds)
				}
				f.wantList(t, "after the apply", made)
			}
		})
	}
}

// Scenario Outline: the saved download came from another source than the feed has now (issues #5909 and #6095)
// GIVEN a feed that was downloaded, and whose source changed since
// WHEN applies run THEN they leave the feed alone, whatever a check that failed since has written;
// WHEN a setting its list was made with changes too and applies run THEN the first parses the saved download with it, unless another parser would
// read that now, and neither asks a source.
func TestAChangedSourceWaitsAndAChangedSettingDoesNot(t *testing.T) {
	t.Parallel()
	for what, tc := range map[string]struct {
		move    func(f *fixture)
		follows bool
	}{
		"another URL": {func(f *fixture) { f.setURL(f.row()["url"].(string) + "/moved") }, true},
		"another URL, whose extension makes another parser read it": {func(f *fixture) { f.setURL(f.row()["url"].(string) + ".txt") }, false},
		"another URL, and a format that the same parser reads":      {func(f *fixture) { f.setURL(f.row()["url"].(string) + ".txt"); f.row()["format"] = "regex" }, true},
		"another user":     {func(f *fixture) { f.row()["credentials"] = "u:p" }, true},
		"names to resolve": {func(f *fixture) { f.row()["format"] = "whois"; f.setURL("feed.example") }, false},
	} {
		for kept, keep := range scheduledOrKept {
			t.Run(kept+", "+what, func(t *testing.T) {
				t.Parallel()
				f, requests := madeFixture(t, keep)
				f.stage.Fetcher.Lookup = func(_ context.Context, _, host string) ([]netip.Addr, error) {
					t.Errorf("%s was looked up", host)
					return nil, errors.New("no lookup")
				}
				source, ok := f.stage.SourceIdentity(build(t, f.input(Input{Trigger: "manual", Scope: "ip", Force: "parse"})).Items[0].Feed)
				if !ok {
					t.Fatal("the feed has no source")
				}
				writeFile(t, f.path(feedstage.CopySource), source)
				before := f.reload(t)

				tc.move(f)
				f.down.Store(true)
				build(t, f.input(named())) // a check that the new source does not answer
				f.down.Store(false)
				asked := requests()
				applies := func(runs ...int) {
					t.Helper()
					for _, want := range runs {
						f.nextUpdate()
						plan, results := f.update(t, Input{Trigger: "apply"})
						if len(results) != want || want == 1 && results[0].Disposition != "reparsed" || requests() != asked || len(plan.PendingFeeds) != 0 {
							t.Errorf("expected %d parses, actual %+v after %d requests, pending %q", want, results, requests()-asked, plan.PendingFeeds)
						}
					}
				}
				applies(0, 0)
				f.wantList(t, "the source alone", before)
				f.group["suppressionCidr"] = int64(16)
				if tc.follows {
					applies(1, 0)
					f.wantList(t, "a setting too", "1.2.3.4\n5.0.0.0/32\n")
				} else {
					applies(0, 0)
					f.wantList(t, "a setting too", before)
				}
				if recorded, err := os.ReadFile(f.path(feedstage.CopySource)); err != nil || string(recorded) != source {
					t.Errorf("the download is recorded as of %q (%v), want its own source %q", recorded, err, source)
				}
			})
		}
	}
}

// WHEN the URL, the format and a setting of a feed change, and nothing can be read of its saved download THEN the parse fails and the last list
// stays (issue #6095).
func TestADownloadThatCannotBeReadKeepsTheList(t *testing.T) {
	t.Parallel()
	for kept, keep := range scheduledOrKept {
		f, requests := madeFixture(t, keep)
		source, _ := f.stage.SourceIdentity(build(t, f.input(Input{Trigger: "manual", Scope: "ip", Force: "parse"})).Items[0].Feed)
		writeFile(t, f.path(feedstage.CopySource), source)
		made := f.reload(t)
		writeFile(t, f.path(".orig"), "no address\n")
		f.setURL(f.row()["url"].(string) + ".txt")
		f.row()["format"], f.group["suppressionCidr"] = "regex", int64(16)
		if _, results := f.update(t, Input{Trigger: "apply"}); len(results) != 1 || results[0].Reason != "no_usable_entry" || requests() != 0 {
			t.Errorf("%s: actual %+v after %d requests", kept, results, requests())
		}
		f.wantList(t, kept, made)
	}
}

// Scenario: nothing says where a download came from, as it was made before Core recorded that
// WHEN an apply runs THEN it is recorded as a download of the feed's source; WHEN the source changes after that THEN the feed is left alone, also
// when the new URL makes another parser read it.
func TestADownloadOfUnknownOriginIsOfTheSourceTheFeedHas(t *testing.T) {
	t.Parallel()
	for kept, keep := range scheduledOrKept {
		for _, changed := range []bool{true, false} {
			f, requests := madeFixture(t, keep)
			f.reload(t)
			if err := os.Remove(f.path(".orig.src")); err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			if changed {
				f.group["suppressionCidr"] = int64(16)
			}
			if _, results := f.update(t, Input{Trigger: "apply"}); len(results) == 1 != changed || requests() != 0 {
				t.Errorf("%s, a changed setting %v: actual %+v after %d requests", kept, changed, results, requests())
			}
			f.setURL(f.row()["url"].(string) + ".txt")
			if _, results := f.update(t, Input{Trigger: "apply"}); len(results) != 0 || requests() != 0 {
				t.Errorf("%s, another source: expected the feed left alone, actual %+v after %d requests", kept, results, requests())
			}
		}
	}
}

// WHEN another source has the same bytes, as a check finds, THEN the saved download is that source's from then on.
func TestACheckThatFindsTheSameBytesMovesTheDownload(t *testing.T) {
	t.Parallel()
	f, requests := madeFixture(t, scheduledOrKept["scheduled"])
	f.update(t, Input{Trigger: "manual", Scope: "ip", Force: "download"})
	f.setURL(f.row()["url"].(string) + "/moved")
	if item := onlyItem(t, build(t, f.input(named()))); item.Change.Verdict != feedstage.VerdictUnchanged {
		t.Fatalf("the check: %+v", item)
	}
	asked := requests()
	f.stage.Config.FloorV4, f.stage.Config.Suppression = 16, true
	if _, results := f.update(t, Input{Trigger: "apply"}); len(results) != 1 || results[0].Disposition != "reparsed" || requests() != asked {
		t.Errorf("expected the feed parsed again, actual %+v after %d requests", results, requests()-asked)
	}
}

// WHEN the format of a feed changes and its URL stays THEN an apply parses its saved download again, with no request.
func TestAnApplyFollowsAChangedFormat(t *testing.T) {
	t.Parallel()
	f, requests := madeFixture(t, scheduledOrKept["scheduled"])
	f.setURL(f.row()["url"].(string) + ".txt") // read as auto unless the format says otherwise
	f.reload(t)
	f.row()["format"] = "regex"
	if _, results := f.update(t, Input{Trigger: "apply"}); len(results) != 1 || results[0].Disposition != "reparsed" || requests() != 0 {
		t.Errorf("expected the feed parsed again without a request, actual %+v after %d requests", results, requests())
	}
}

// Scenario: a changed setting reaches the Blacklist categories too
// GIVEN the categories of a provider that an Update built, and no new download
// WHEN a DNSBL parse setting changes and an apply runs THEN both are parsed again; WHEN the next apply runs THEN neither is.
func TestAnApplyFollowsAChangedSettingOfTheCategories(t *testing.T) {
	c := newCategoryFixture(t)
	c.publish(t)
	stage := c.in.Stages["dnsbl"]
	var err error
	if stage.Config.ICANN, err = feedparse.LoadICANNTLDs("../../../../src/usr/local/pkg/pfblockerng/core/share/dnsbl_psl"); err != nil {
		t.Fatal(err)
	}
	for _, item := range build(t, Input{Trigger: "manual", Scope: "dnsbl", Force: "parse", BlacklistDir: c.in.BlacklistDir,
		Stages: c.in.Stages, Settings: c.in.Settings}).Items {
		if r := stage.Run(t.Context(), item.Feed, item.Change); r.Disposition == "failed" {
			t.Fatalf("the Reload: %+v", r)
		}
	}
	in := c.in
	in.Trigger = "apply"
	if got := build(t, in).Items; len(got) != 0 {
		t.Fatalf("before the change: expected no category, actual %+v", got)
	}
	stage.Config.DNSBLIP = true
	got := categories(build(t, in))
	if len(got) != 2 {
		t.Fatalf("expected both categories, actual %+v", got)
	}
	for name, item := range got {
		if r := stage.Run(t.Context(), item.Feed, item.Change); r.Disposition != "reparsed" {
			t.Errorf("%s: expected it parsed again, actual %+v", name, r)
		}
	}
	if again := build(t, in).Items; len(again) != 0 {
		t.Errorf("a second apply: expected no category, actual %+v", again)
	}
}

// Scenario Outline: the feed folder cannot be recovered, so that nothing can be compared
// WHEN an apply runs THEN it reports the feed and leaves nothing pending;
// WHEN the folder is repaired and an apply runs THEN a feed whose setting changed is parsed from its saved download, an unchanged one is
// not run, and neither asks the source.
func TestAnApplyReportsAFolderItCannotCompare(t *testing.T) {
	for name, changed := range map[string]bool{"a changed setting": true, "no change": false} {
		t.Run(name, func(t *testing.T) {
			f, requests := madeFixture(t, scheduledOrKept["scheduled"])
			f.reload(t)
			if changed {
				f.group["suppressionCidr"] = int64(16)
			}
			broken := filepath.Join(f.dir, ".pfbrun-A_v4")
			writeFile(t, broken, "") // a run folder that is no directory
			plan := build(t, f.input(Input{Trigger: "apply"}))
			if item := onlyItem(t, plan); item.Stopped != "feed_folder_unrecoverable" || len(plan.PendingFeeds) != 0 {
				t.Errorf("expected feed_folder_unrecoverable and nothing pending, actual %+v, pending %q", item, plan.PendingFeeds)
			}
			if err := os.Remove(broken); err != nil {
				t.Fatal(err)
			}
			_, results := f.update(t, Input{Trigger: "apply", PendingFeeds: plan.PendingFeeds})
			if len(results) == 1 != changed || changed && results[0].Disposition != "reparsed" || requests() != 0 {
				t.Errorf("after the repair: actual %+v after %d requests", results, requests())
			}
		})
	}
}

// Scenario Outline: which source a saved download came from is recorded with it (issue #5909)
// WHEN a feed is downloaded or resolved THEN the record names its source; WHEN its source changes and it is downloaded or resolved again
// THEN the record names the new one.
func TestADownloadRecordsItsSource(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		format string
		move   func(f *fixture)
	}{
		"a download":    {"auto", func(f *fixture) { f.setURL(f.row()["url"].(string) + "/moved") }},
		"a domain list": {"whois", func(f *fixture) { f.setURL("other.example") }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, _, _ := keptFixture(t, func(*fixture) {})
			f.stage.Fetcher.Lookup = func(context.Context, string, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("203.0.113.1")}, nil
			}
			if f.row()["format"] = tc.format; tc.format == "whois" {
				f.setURL("feed.example")
			}
			for _, suffix := range []string{".orig", feedstage.CopySource} { // never downloaded
				if err := os.Remove(f.path(suffix)); err != nil && !errors.Is(err, os.ErrNotExist) {
					t.Fatal(err)
				}
			}
			before := ""
			for _, step := range []string{"the first", "after the source changed"} {
				plan, results := f.update(t, Input{Trigger: "manual", Scope: "ip", Force: "download"})
				if len(results) != 1 || results[0].Disposition == "failed" {
					t.Fatalf("%s: %+v", step, results)
				}
				want, ok := f.stage.SourceIdentity(plan.Items[0].Feed)
				if got, err := os.ReadFile(f.path(feedstage.CopySource)); err != nil || !ok || string(got) != want || want == before {
					t.Errorf("%s: the record is %q (%v), want %q, another one than %q", step, got, err, want, before)
				}
				before = want
				tc.move(f)
			}
		})
	}
}

// etagFixture is a feed that a check found unchanged, whose server gives the same list and ETag at every address, and how often it sent
// the list whole; asked runs before each answer.
func etagFixture(t *testing.T, asked func(f *fixture, path string)) (f *fixture, whole *atomic.Int32) {
	t.Helper()
	whole = new(atomic.Int32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked(f, r.URL.Path)
		if r.Header.Get("If-None-Match") != "" {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		whole.Add(1)
		w.Header().Set("ETag", `"a"`)
		_, _ = w.Write([]byte("1.2.3.4\n"))
	}))
	t.Cleanup(srv.Close)
	f = newFixture(t, remoteURL(srv)+"/list")
	if item := onlyItem(t, build(t, f.input(named()))); item.Change.Verdict != feedstage.VerdictUnchanged || !present(f.path(".orig.etag")) {
		t.Fatalf("before: %+v, want an unchanged feed with a validator", item)
	}
	return f, whole
}

// WHEN an apply runs between a change of the URL and its undoing THEN the next check still asks whether the list changed (issue #5909).
func TestAnApplyKeepsTheValidatorsOfAChangedSource(t *testing.T) {
	t.Parallel()
	f, whole := etagFixture(t, func(*fixture, string) {})
	before, url := whole.Load(), f.row()["url"].(string)
	f.setURL(url + "/moved")
	f.update(t, Input{Trigger: "apply"})
	f.setURL(url)
	if item := onlyItem(t, build(t, f.input(named()))); item.Change.Verdict != feedstage.VerdictUnchanged || whole.Load() != before {
		t.Errorf("the check = %+v, and the list was sent %d times, want unchanged and none", item, whole.Load()-before)
	}
}

// WHEN a check finds the same list at another address and cannot record that THEN it leaves no validator of the new source beside the
// record of the former one (issue #5909).
func TestACheckThatCannotRecordTheSourceKeepsNoValidators(t *testing.T) {
	t.Parallel()
	f, _ := etagFixture(t, func(f *fixture, path string) {
		if path == "/list/moved" { // from here on the record cannot be written
			if err := os.Mkdir(f.path(feedstage.CopySource+".part"), 0o700); err != nil {
				t.Error(err)
			}
		}
	})
	f.setURL(f.row()["url"].(string) + "/moved")
	if item := onlyItem(t, build(t, f.input(named()))); item.Stopped != "probe_source_write_failed" || present(f.path(".orig.etag")) {
		t.Errorf("the check stopped with %q, an ETag kept: %v; want probe_source_write_failed and none", item.Stopped, present(f.path(".orig.etag")))
	}
}

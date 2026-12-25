package worklist

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse"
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
		"a new pre-script":        {nil, func(f *fixture) { f.script("preScript", "ip_pre_a.star") }},
		"another pre-script": {func(f *fixture) { f.script("preScript", "ip_pre_a.star") },
			func(f *fixture) { f.script("preScript", "ip_pre_b.star") }},
		"no pre-script any more": {func(f *fixture) { f.script("preScript", "ip_pre_a.star") },
			func(f *fixture) { f.script("preScript", "") }},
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

// WHEN the credential set of such a feed has no value THEN an apply still parses its saved download, which needs none.
func TestAnApplyParsesAFeedWhoseCredentialIsMissing(t *testing.T) {
	t.Parallel()
	f, _ := madeFixture(t, scheduledOrKept["scheduled"])
	f.withSet(Input{}, "") // the feed's source, before it is downloaded
	f.reload(t)
	f.group["suppressionCidr"] = int64(16)
	in := f.input(Input{Trigger: "apply"})
	in.Settings["credentials"] = credentialSets("")
	item := onlyItem(t, build(t, in))
	if r := f.stage.Run(t.Context(), item.Feed, item.Change); item.Stopped != "" || r.Disposition != "reparsed" {
		t.Errorf("expected the feed parsed again, actual stopped %q, %+v", item.Stopped, r)
	}
}

// Scenario Outline: no request can be made for a feed whose setting changed, as its credential set has no value
// WHEN another Update than an apply is planned THEN it leaves an apply owed: one that is owed already, or, when it is manual, of both scopes
// and does not run the feed, a new one; one that names the feed as stopped owes none.
func TestAnUpdateLeavesAnApplyOwedForAFeedWithoutItsCredential(t *testing.T) {
	t.Parallel()
	download := Input{Trigger: "manual", Scope: "both", Force: "download"}
	ip, owed, retry := download, download, Input{Trigger: "retry", ApplyOwed: true}
	ip.Scope, owed.ApplyOwed = "ip", true
	for name, tc := range map[string]struct {
		kept string
		in   Input
		want bool
	}{
		"Never, a retry with a debt":                 {"Never", retry, true},
		"scheduled, a retry with a debt":             {"scheduled", retry, true},
		"Never, a forced download":                   {"Never", download, true},
		"Never, a forced download of the IP scope":   {"Never", ip, false},
		"scheduled, a forced download":               {"scheduled", download, false},
		"scheduled, a forced download with the debt": {"scheduled", owed, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, _ := madeFixture(t, scheduledOrKept[tc.kept])
			f.withSet(Input{}, "") // the feed's source, before it is downloaded
			f.reload(t)
			for _, limit := range []int64{0, 16} {
				f.group["suppressionCidr"] = limit
				in := f.input(tc.in)
				in.Settings["credentials"] = credentialSets("")
				if plan := build(t, in); plan.Differs != (tc.want && limit != 0) {
					t.Errorf("limit %d: Differs %v, want %v", limit, plan.Differs, tc.want && limit != 0)
				}
			}
		})
	}
}

// Scenario Outline: the pre-script that made a feed's list is deleted
// WHEN applies run THEN each one runs the feed, which keeps its list, makes no request and is not left pending: it fails, or on Hold is held;
// WHEN the script is back THEN the feed is left alone.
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
			reason := map[bool]string{true: "hold", false: "script_failed"}[kept == "Hold"]
			for range 2 {
				f.nextUpdate()
				plan, results := f.update(t, Input{Trigger: "apply"})
				if item := onlyItem(t, plan); !item.Reparse || len(plan.PendingFeeds) != 0 {
					t.Errorf("expected the feed parsed again alone and not pending, actual %+v, pending %q", item, plan.PendingFeeds)
				}
				if len(results) != 1 || results[0].Reason != reason || requests() != 0 {
					t.Errorf("expected %s without a request, actual %+v after %d", reason, results, requests())
				}
				f.wantList(t, "without the script", made)
			}
			if err := os.Rename(script+".gone", script); err != nil {
				t.Fatal(err)
			}
			f.nextUpdate()
			if _, results := f.update(t, Input{Trigger: "apply"}); len(results) != 0 {
				t.Errorf("with the script back: expected the feed left alone, actual %+v", results)
			}
		})
	}
}

// Scenario Outline: the saved download came from another source than the feed has now (issue #5909)
// GIVEN a feed that was downloaded, and whose source changed since, together with a setting its list was made with
// WHEN an apply runs THEN it leaves the feed alone, whatever a check that failed since has written, and an owed apply can be paid;
// WHEN the source is the former one again and an apply runs THEN the feed is parsed again.
func TestAnApplyLeavesTheDownloadOfAnotherSourceAlone(t *testing.T) {
	t.Parallel()
	for what, move := range map[string]func(f *fixture){
		"another URL": func(f *fixture) { f.setURL(f.row()["url"].(string) + "/moved") },
		"another URL, whose extension makes another parser read it, alone": func(f *fixture) {
			f.setURL(f.row()["url"].(string) + ".txt")
			f.group["suppressionCidr"] = int64(0)
		},
		"another user":     func(f *fixture) { f.row()["credentials"] = "u:p" },
		"names to resolve": func(f *fixture) { f.row()["format"] = "whois"; f.setURL("feed.example") },
		"no source":        func(f *fixture) { f.setURL("") },
	} {
		for kept, keep := range scheduledOrKept {
			t.Run(kept+", "+what, func(t *testing.T) {
				t.Parallel()
				f, requests := madeFixture(t, keep)
				f.stage.Fetcher.Lookup = func(_ context.Context, _, host string) ([]netip.Addr, error) {
					t.Errorf("%s was looked up", host)
					return nil, errors.New("no lookup")
				}
				if _, results := f.update(t, Input{Trigger: "manual", Scope: "ip", Force: "download", AllFeeds: true}); len(results) != 1 || results[0].Disposition == "failed" {
					t.Fatalf("the download: %+v", results)
				}
				before, url, format := f.reload(t), f.row()["url"], f.row()["format"]

				f.group["suppressionCidr"] = int64(16)
				move(f)
				f.down.Store(true)
				build(t, f.input(named())) // a check that the new source does not answer
				f.down.Store(false)
				asked := requests()
				for range 2 {
					f.nextUpdate()
					plan, results := f.update(t, Input{Trigger: "apply"})
					if len(results) != 0 || requests() != asked || len(plan.PendingFeeds) != 0 {
						t.Errorf("expected the feed left alone, actual %+v after %d requests, pending %q", results, requests()-asked, plan.PendingFeeds)
					}
				}
				f.wantList(t, "after the applies", before)
				if plan := build(t, f.input(Input{Trigger: "retry", ApplyOwed: true})); plan.Differs {
					t.Error("the feed keeps the apply owed")
				}

				f.row()["url"], f.row()["format"], f.row()["credentials"] = url, format, ""
				f.group["suppressionCidr"] = int64(16)
				if _, results := f.update(t, Input{Trigger: "apply"}); len(results) != 1 || results[0].Disposition != "reparsed" {
					t.Errorf("the former source: expected the feed parsed again, actual %+v", results)
				}
			})
		}
	}
}

// Scenario: nothing says where a download came from, as it was made before Core recorded that
// WHEN a setting changes and an apply runs THEN it is taken for a download of the feed's source, and the feed is parsed again;
// WHEN the source and a setting change after an apply has run THEN the feed is left alone.
func TestADownloadOfUnknownOriginIsOfTheSourceTheFeedHas(t *testing.T) {
	t.Parallel()
	for kept, keep := range scheduledOrKept {
		for _, changed := range []bool{true, false} {
			f, requests := madeFixture(t, keep)
			f.reload(t)
			if err := os.Remove(f.path(".orig.src")); err != nil {
				t.Fatal(err)
			}
			if changed {
				f.group["suppressionCidr"] = int64(16)
			}
			if _, results := f.update(t, Input{Trigger: "apply"}); len(results) == 1 != changed || requests() != 0 {
				t.Errorf("%s, a changed setting %v: actual %+v after %d requests", kept, changed, results, requests())
			}
			f.group["suppressionCidr"] = int64(20)
			f.setURL(f.row()["url"].(string) + "/moved")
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

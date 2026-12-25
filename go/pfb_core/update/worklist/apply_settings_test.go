package worklist

import (
	"os"
	"path/filepath"
	"testing"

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
	f, hits, _ := keptFixture(t, keep)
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
// WHEN a setting its list was made with changes, its URL too, and that Update runs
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
					f.setURL(f.row()["url"].(string) + "/moved")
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
	f.reload(t)
	f.group["suppressionCidr"] = int64(16)
	item := onlyItem(t, build(t, f.withSet(Input{Trigger: "apply"}, "")))
	if r := f.stage.Run(t.Context(), item.Feed, item.Change); item.Stopped != "" || r.Disposition != "reparsed" {
		t.Errorf("expected the feed parsed again, actual stopped %q, %+v", item.Stopped, r)
	}
}

// WHEN the format of a feed becomes one that is resolved THEN an apply looks nothing up: the next check does.
func TestAnApplyResolvesNoFeedWhoseFormatChanged(t *testing.T) {
	t.Parallel()
	f, requests := madeFixture(t, scheduledOrKept["scheduled"])
	f.reload(t)
	f.row()["format"] = "whois"
	f.setURL("feed.example") // the fixture has no lookup: a run that asks fails
	if _, results := f.update(t, Input{Trigger: "apply"}); len(results) > 1 || requests() != 0 ||
		len(results) == 1 && results[0].Disposition != "reparsed" {
		t.Errorf("expected no lookup, actual %+v after %d requests", results, requests())
	}
}

// Scenario: a changed setting reaches the Blacklist categories too
// GIVEN the categories of a provider that an Update built, and no new download
// WHEN a DNSBL parse setting changes and an apply runs THEN both are parsed again; WHEN the next apply runs THEN neither is.
func TestAnApplyFollowsAChangedSettingOfTheCategories(t *testing.T) {
	c := newCategoryFixture(t)
	c.publish(t)
	stage := c.in.Stages["dnsbl"]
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
	for _, changed := range []bool{true, false} {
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
			t.Errorf("after the repair, changed %v: actual %+v after %d requests", changed, results, requests())
		}
	}
}

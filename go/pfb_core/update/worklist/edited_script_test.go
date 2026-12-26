package worklist

import (
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedstage"
)

// scriptChanges are the ways a list script changes, for a feed whose list the pre-script a made, or no script: made and makes are its list before
// and after.
var scriptChanges = map[string]struct {
	script, content string // the pre-script before, and its content when it is not a's
	change          func(t *testing.T, f *fixture, dir string)
	made, makes     string
}{
	"a script is selected": {"", "", func(_ *testing.T, f *fixture, _ string) { f.script("preScript", "ip_pre_a.star") }, saved, "7.7.7.1\n"},
	"another is selected":  {"ip_pre_a.star", "", func(_ *testing.T, f *fixture, _ string) { f.script("preScript", "ip_pre_b.star") }, "7.7.7.1\n", "7.7.7.2\n"},
	"none is any more":     {"ip_pre_a.star", "", func(_ *testing.T, f *fixture, _ string) { f.script("preScript", "") }, "7.7.7.1\n", saved},
	"it is edited": {"ip_pre_a.star", "", func(t *testing.T, _ *fixture, dir string) {
		writeFile(t, filepath.Join(dir, "ip_pre_a.star"), star("7.7.7.3"))
	}, "7.7.7.1\n", "7.7.7.3\n"},
	"a file that it loads is edited": {"ip_pre_own.star", "load(\"rows.star\", \"rows\")\ndef transform(text, family):\n    return rows\n",
		func(t *testing.T, _ *fixture, dir string) {
			writeFile(t, filepath.Join(dir, "rows.star"), "rows = [\"7.7.7.3\"]\n")
		}, "7.7.7.1\n", "7.7.7.3\n"},
}

// Scenario Outline: a changed list script waits for the feed's own time (issue #6095)
// GIVEN a feed with its list and its saved download
// WHEN its list script changes, and an Update runs at which the feed is not due: an apply, one that finds a change waiting or an apply owed, one
// of a changed Extra, or a manual one without a force
// THEN the feed keeps its list, its source is not asked, and nothing is left pending;
// WHEN the feed is due and its source is unchanged, or a Reload runs THEN the script makes the list from the saved download, but on Hold or in a
// group updated Never only the Reload does.
func TestAChangedListScriptWaitsForTheFeedsOwnTime(t *testing.T) {
	t.Parallel()
	for kept, keep := range scheduledOrKept {
		for what, c := range scriptChanges {
			t.Run(kept+", "+what, func(t *testing.T) {
				t.Parallel()
				f, requests := madeFixture(t, keep)
				dir := f.stage.Paths.ScriptDirs[0]
				if c.content != "" {
					writeFile(t, filepath.Join(dir, c.script), c.content)
					writeFile(t, filepath.Join(dir, "rows.star"), "rows = [\"7.7.7.1\"]\n")
				}
				f.script("preScript", c.script)
				if made := f.reload(t); made != c.made {
					t.Fatalf("before: the list is %q, want %q", made, c.made)
				}
				c.change(t, f, dir)

				for when, in := range map[string]Input{
					"an apply":                          {Trigger: "apply"},
					"a scheduled Update, change waits":  {Trigger: "scheduled", ChangeWaits: true},
					"a retry, an apply owed":            {Trigger: "retry", ApplyOwed: true},
					"a scheduled Update, changed Extra": {Trigger: "scheduled", ExtrasChanged: true},
					"a plain manual Update":             {Trigger: "manual", Scope: "both", Force: "none"},
				} {
					plan, _ := f.update(t, in)
					if len(plan.PendingFeeds) != 0 || requests() != 0 {
						t.Errorf("%s: pending %q, %d requests; want none", when, plan.PendingFeeds, requests())
					}
					f.wantList(t, when, c.made)
				}

				due := map[bool]string{true: c.makes, false: c.made}[kept == "scheduled"]
				if kept == "scheduled" {
					f.unchangedAtSource(t)
				}
				plan, _ := f.update(t, named())
				if kept == "scheduled" && (len(plan.Items) != 1 || plan.Items[0].Change.Verdict != feedstage.VerdictUnchanged) {
					t.Errorf("at its time: %+v, want one feed whose source is unchanged", plan.Items)
				}
				f.wantList(t, "at its time", due)
				if got := f.reload(t); got != c.makes {
					t.Errorf("after a Reload: the list is %q, want %q", got, c.makes)
				}
			})
		}
	}
}

// WHEN a feed is new, or its saved download is gone THEN the next apply downloads it, and the script that is selected then makes its list.
func TestANewFeedTakesTheScriptItHas(t *testing.T) {
	t.Parallel()
	for name, lose := range map[string]func(f *fixture, t *testing.T){
		"new":               (*fixture).added, // which never ran
		"no saved download": func(f *fixture, t *testing.T) { f.reload(t); f.lost(t) },
	} {
		f, requests := madeFixture(t, func(*fixture) {})
		lose(f, t)
		f.script("preScript", "ip_pre_a.star")
		f.update(t, Input{Trigger: "apply"})
		if f.wantList(t, name, "7.7.7.1\n"); requests() != 1 {
			t.Errorf("%s: %d requests, want one", name, requests())
		}
	}
}

// WHEN the URL of a feed changes, to one that another parser reads, and a list script is selected THEN no Update without a request runs the script.
func TestAChangedListScriptWaitsBesideAChangedURL(t *testing.T) {
	t.Parallel()
	for kept, keep := range scheduledOrKept {
		for when, in := range map[string]Input{"an apply": quiet["an apply"], "a plain Update": quiet["a plain Update"], "an Extra": {Trigger: "scheduled", ExtrasChanged: true}} {
			f, requests := madeFixture(t, keep)
			source, _ := f.stage.SourceIdentity(build(t, f.input(Input{Trigger: "manual", Scope: "ip", Force: "parse"})).Items[0].Feed)
			writeFile(t, f.path(feedstage.CopySource), source)
			made := f.reload(t)
			f.setURL(f.row()["url"].(string) + ".txt")
			f.script("preScript", "ip_pre_a.star")
			f.update(t, in)
			if f.wantList(t, kept+", "+when, made); requests() != 0 {
				t.Errorf("%s, %s: %d requests, want none", kept, when, requests())
			}
		}
	}
}

func star(entry string) string {
	return "def transform(text, family):\n    return [\"" + entry + "\"]\n"
}

// unchangedAtSource makes f's server answer with the saved download.
func (f *fixture) unchangedAtSource(t *testing.T) {
	t.Helper()
	srv := servedBodies(t, map[string]string{"/list": saved})
	f.setURL(remoteURL(srv) + "/list")
}

// nextUpdate gives f the stage of another Update: each has its own.
func (f *fixture) nextUpdate() {
	f.stage = &feedstage.Stage{Paths: f.stage.Paths, Fetcher: f.stage.Fetcher, Config: f.stage.Config}
}

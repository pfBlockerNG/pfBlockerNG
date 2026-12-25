package worklist

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedstage"
)

// Scenario Outline: an edited list script takes effect at the next apply (issue #5909)
// GIVEN a feed with its list and its saved download, and a list script that made the list
// WHEN an apply runs THEN the feed is not parsed again, whatever other file of the script folders changed that the script cannot read;
// WHEN the script, or a file that it loads, is edited and an apply runs THEN the list is what the script makes now, and the source is
// not asked; WHEN the next apply runs THEN the feed is not parsed again.
func TestAnApplyFollowsAnEditedListScript(t *testing.T) {
	t.Parallel()
	const rows = "load(\"rows.star\", \"rows\")\ndef transform(text, family):\n    return rows\n"
	for what, c := range map[string]struct{ slot, script, content, edited, before, after, made, makes string }{
		"a script": {"preScript", "ip_pre_own.star", "", "ip_pre_own.star", star("7.7.7.1"), star("7.7.7.2"), "7.7.7.1\n", "7.7.7.2\n"},
		"a file that a script loads": {"preScript", "ip_pre_own.star", rows, "rows.star",
			"rows = [\"7.7.7.1\"]\n", "rows = [\"7.7.7.2\"]\n", "7.7.7.1\n", "7.7.7.2\n"},
		"a shell script": {"preScript", "ip_pre_own.sh", "", "ip_pre_own.sh",
			"#!/bin/sh\necho 7.7.7.1 > \"$1\"\n", "#!/bin/sh\necho 7.7.7.2 > \"$1\"\n", "7.7.7.1\n", "7.7.7.2\n"},
		"a post-script, whose output is no list": {"postScript", "ip_post_own.sh", "", "ip_post_own.sh",
			"#!/bin/sh\n", "#!/bin/sh\nexit 0\n", saved, saved},
	} {
		for kept, keep := range scheduledOrKept {
			t.Run(kept+", "+what, func(t *testing.T) {
				t.Parallel()
				f, requests := madeFixture(t, keep)
				dir := f.stage.Paths.ScriptDirs[0]
				if c.content != "" {
					writeExecutable(t, filepath.Join(dir, c.script), c.content)
				}
				writeExecutable(t, filepath.Join(dir, c.edited), c.before)
				f.script(c.slot, c.script)
				if made := f.reload(t); made != c.made {
					t.Fatalf("before: the list is %q", made)
				}
				apply := func(when, disposition, list string) {
					t.Helper()
					f.nextUpdate()
					_, results := f.update(t, Input{Trigger: "apply"})
					got := ""
					for _, r := range results {
						got += r.Disposition
					}
					if made, err := os.ReadFile(f.path(".parsed.ip")); got != disposition || err != nil || string(made) != list || requests() != 0 {
						t.Errorf("%s: expected %q and the list %q, actual %q, %q, %v after %d requests", when, disposition, list, got, made, err, requests())
					}
				}

				writeExecutable(t, filepath.Join(dir, "ip_pre_other.sh"), "#!/bin/sh\nexit 0\n")
				apply("nothing edited", "", c.made)
				writeExecutable(t, filepath.Join(dir, c.edited), c.after)
				apply("edited", "reparsed", c.makes)
				apply("the next apply", "", c.makes)
			})
		}
	}
}

func star(entry string) string {
	return "def transform(text, family):\n    return [\"" + entry + "\"]\n"
}

// nextUpdate gives f the stage of another Update: each has its own.
func (f *fixture) nextUpdate() {
	f.stage = &feedstage.Stage{Paths: f.stage.Paths, Fetcher: f.stage.Fetcher, Config: f.stage.Config}
}

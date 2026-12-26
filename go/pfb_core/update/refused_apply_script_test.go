package update

import (
	"os"
	"path/filepath"
	"testing"
)

// Scenario: a feed's post-script does not exist, and nothing else changed (issue #5909)
// WHEN an apply runs THEN list_script_refused is open for the feed, without the feed being parsed;
// WHEN the script is selected no more and an apply runs THEN it is closed.
func TestAnApplyReportsARefusedScriptWithoutAParse(t *testing.T) {
	fx := newLoopFixture(t)
	must(t, fx, manual(), 500, false)
	list := filepath.Join(fx.db, "original", "A_v4.parsed.ip")
	first := filepath.Join(fx.root, "first-list")
	if err := os.Link(list, first); err != nil { // a parse replaces the published file
		t.Fatal(err)
	}
	unparsed := func(when string) {
		t.Helper()
		have, err := os.Stat(list)
		want, werr := os.Stat(first)
		if err != nil || werr != nil || !os.SameFile(have, want) {
			t.Errorf("%s: the feed was parsed again (%v, %v)", when, err, werr)
		}
	}
	row := rows(groupOf(fx, "feeds/ipv4")["entries"])[0]
	row["postScript"] = "ip_post_gone.sh"
	fx.reply(t)
	for _, at := range []int64{1000, 2000} {
		must(t, fx, Request{Trigger: "apply"}, at, false)
		wantOpen(t, fx, "with the refused script", "feed/ipv4:A_v4 script list_script_refused 1000")
		unparsed("with the refused script")
	}
	row["postScript"] = ""
	fx.reply(t)
	must(t, fx, Request{Trigger: "apply"}, 3000, false)
	wantOpen(t, fx, "without a script")
	unparsed("without a script")
}

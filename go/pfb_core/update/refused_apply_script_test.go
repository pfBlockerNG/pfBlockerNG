package update

import "testing"

// Scenario: a feed's post-script does not exist, and nothing else changed (issue #5909)
// WHEN an apply runs THEN list_script_refused is open for the feed, without the feed being parsed;
// WHEN the script is selected no more and an apply runs THEN it is closed.
func TestAnApplyReportsARefusedScriptWithoutAParse(t *testing.T) {
	fx := newLoopFixture(t)
	must(t, fx, manual(), 500, false)
	row := rows(groupOf(fx, "feeds/ipv4")["feeds"])[0]
	row["postScript"] = "ip_post_gone.sh"
	fx.reply(t)
	for _, at := range []int64{1000, 2000} {
		must(t, fx, Request{Trigger: "apply"}, at, false)
		wantOpen(t, fx, "with the refused script", "feed/ipv4:A_v4 script list_script_refused 1000")
	}
	row["postScript"] = ""
	fx.reply(t)
	must(t, fx, Request{Trigger: "apply"}, 3000, false)
	wantOpen(t, fx, "without a script")
}

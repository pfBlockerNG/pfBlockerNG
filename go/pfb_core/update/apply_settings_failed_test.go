package update

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// orig is the saved download of the IPv4 feed header.
func orig(t *testing.T, fx *loopFixture, header string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(fx.db, "original", header+"_v4.orig"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Scenario: the apply that follows a changed parse setting does not end well (issue #5909)
//
//	Given two published feeds, of which one has a new source since, and a changed CIDR limit of their group
//	When the apply parses them again, and then fails, defers or refuses its request
//	Then no feed is left pending, and an apply is owed;
//	When the next apply, or a scheduled Update with nothing due, runs
//	Then it loads the sets of the new lists, no source is asked, and nothing is owed any more.
func TestAFailedApplyOfAChangedSettingAsksNoSource(t *testing.T) {
	for _, tc := range []struct{ name, exit, state, next string }{
		{"a failed apply, then an apply", "1", "enabled", "apply"},
		{"a failed apply, then a scheduled Update", "1", "enabled", "scheduled"},
		{"a failed apply of a feed on Hold", "1", "hold", "apply"},
		{"a deferred apply, then an apply", "75", "enabled", "apply"},
		{"a deferred apply, then a scheduled Update", "75", "enabled", "scheduled"},
		{"a refused request, then an apply", "2", "enabled", "apply"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newLoopFixture(t)
			const source = "93.184.216.0/22\n93.184.220.1\n"
			touch(t, filepath.Join(fx.src, "A.txt"), source)
			must(t, fx, manual(), 500, false)
			rows(groupOf(fx, "feeds/ipv4")["entries"])[0]["state"] = tc.state
			touch(t, filepath.Join(fx.src, "A.txt"), "198.51.100.7\n")
			groupOf(fx, "feeds/ipv4")["suppressionCidr"] = 24
			fx.reply(t)

			failApply(t, fx, "", tc.exit)
			must(t, fx, Request{Trigger: "apply"}, 1000, true)
			if left := readUpdaterState(fx.state).PendingFeeds; len(left) != 0 || !owed(t, fx) {
				t.Errorf("after the first apply: pending %q (want none), owed %v (want true)", left, owed(t, fx))
			}

			succeedApply(t, fx)
			runs := fx.applyRuns(t)
			must(t, fx, Request{Trigger: tc.next}, 2000, false)
			if got := orig(t, fx, "A"); got != source {
				t.Errorf("the source was asked off its schedule: the saved download is %q", got)
			}
			if got := strings.Join(e2eSets(t, fx.storeOf())["pfB_Abuse_v4"], " "); got != "93.184.216.0 93.184.217.1 93.184.220.1" {
				t.Errorf("the set does not hold the members of the new lists: %q", got)
			}
			if fx.applyRuns(t) != runs+1 {
				t.Fatalf("apply runs %d, want %d", fx.applyRuns(t), runs+1)
			}
			g, err := fx.storeOf().Generation("ip-set/Abuse/ipv4")
			if err != nil {
				t.Fatal(err)
			}
			if st := readUpdaterState(fx.state); st.Requested["ip-set/Abuse/ipv4"] != g || st.ApplyOwed || len(st.PendingFeeds) != 0 {
				t.Errorf("after the second apply: requested %v (want generation %d), owed %v, pending %q", st.Requested, g, st.ApplyOwed, st.PendingFeeds)
			}
		})
	}
}

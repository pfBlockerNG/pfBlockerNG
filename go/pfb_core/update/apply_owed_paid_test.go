package update

import (
	"path/filepath"
	"strings"
	"testing"
)

// Scenario: another Update succeeds before the apply that is owed (issue #5909)
//
//	Given an apply that follows a changed CIDR limit, and that is stopped before it parsed the feeds again, or just after
//	When another Update runs and applies: a scheduled one with another feed due, or a forced download, which does not download the feeds set to Never
//	Then the set holds the members of the new lists, as after the apply (issue #6095), and nothing is owed any more.
func TestAnotherUpdatePaysTheOwedApply(t *testing.T) {
	const oldSet, newSet = "93.184.216.0/22 93.184.220.1", "93.184.216.0 93.184.217.1 93.184.220.1"
	scheduled := Request{Trigger: "scheduled", Feeds: []string{"dnsbl:D"}}
	for _, tc := range []struct {
		name, frequency, stop string
		next                  Request
	}{
		{"a scheduled Update, nothing parsed", "01hour", "ip", scheduled},
		{"a scheduled Update, all parsed", "01hour", "publish-ip", scheduled},
		{"a forced download, nothing parsed", "Never", "ip", Request{Trigger: "manual", Scope: "both", Force: "download"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newLoopFixture(t)
			touch(t, filepath.Join(fx.src, "A.txt"), "93.184.216.0/22\n93.184.220.1\n")
			must(t, fx, manual(), 500, false)
			groupOf(fx, "feeds/ipv4")["suppressionCidr"], groupOf(fx, "feeds/ipv4")["updateFrequency"] = 24, tc.frequency
			fx.reply(t)
			stopBefore(t, tc.stop, func() { _ = timedRun(t, fx, Request{Trigger: "apply"}, 1000, 1010) })
			check := func(when, set string, debt bool) {
				t.Helper()
				if got := strings.Join(e2eSets(t, fx.storeOf())["pfB_Abuse_v4"], " "); got != set || owed(t, fx) != debt {
					t.Errorf("%s: the set holds %q (want %q), owed %v (want %v)", when, got, set, owed(t, fx), debt)
				}
			}
			check("after the stopped apply", oldSet, true)

			runs := fx.applyRuns(t)
			must(t, fx, tc.next, 2000, false)
			if fx.applyRuns(t) != runs+1 {
				t.Fatalf("apply runs %d, want %d", fx.applyRuns(t), runs+1)
			}
			check("after the other Update", newSet, false)
		})
	}
}

// Scenario Outline: a manual Update runs while a saved change waits (issues #5909 and #6095)
//
//	Given a changed CIDR limit of a group that is not downloaded again by itself, which waits for an apply
//	When a manual Update runs and succeeds
//	Then the set holds the members of the new lists, and nothing is owed but by one of the IP scope that parsed a saved download for the change;
//	When an apply runs THEN nothing is owed any more.
func TestAManualUpdateFollowsAChangedSetting(t *testing.T) {
	const newSet = "93.184.216.0 93.184.217.1 93.184.220.1"
	for _, tc := range []struct {
		name, frequency, state, scope, force string
		owed                                 bool
	}{
		{"no force, scheduled", "01hour", "enabled", "both", "none", false},
		{"no force, Never", "Never", "enabled", "both", "none", false},
		{"no force, Hold", "01hour", "hold", "both", "none", false},
		{"forced download, scheduled", "01hour", "enabled", "both", "download", false},
		{"forced download, Never", "Never", "enabled", "both", "download", false},
		{"forced download of the IP scope, Never", "Never", "enabled", "ip", "download", true},
		{"forced download, Hold", "01hour", "hold", "both", "download", false},
		{"forced both, Never", "Never", "enabled", "both", "both", false},
		{"forced parse, Never", "Never", "enabled", "both", "parse", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newLoopFixture(t)
			touch(t, filepath.Join(fx.src, "A.txt"), "93.184.216.0/22\n93.184.220.1\n")
			must(t, fx, manual(), 500, false)
			group := groupOf(fx, "feeds/ipv4")
			group["suppressionCidr"], group["updateFrequency"] = 24, tc.frequency
			for _, row := range rows(group["entries"]) {
				row["state"] = tc.state
			}
			fx.replyPending(t, true)
			must(t, fx, Request{Trigger: "manual", Scope: tc.scope, Force: tc.force}, 1000, false)
			set := func() string { return strings.Join(e2eSets(t, fx.storeOf())["pfB_Abuse_v4"], " ") }
			if got := set(); got != newSet || owed(t, fx) != tc.owed {
				t.Errorf("after the manual Update: the set holds %q (want %q), owed %v (want %v)", got, newSet, owed(t, fx), tc.owed)
			}
			must(t, fx, Request{Trigger: "apply"}, 2000, false)
			if got := set(); got != newSet || owed(t, fx) {
				t.Errorf("after the apply: the set holds %q (want %q), owed %v", got, newSet, owed(t, fx))
			}
		})
	}
}

// stopBefore runs an Update that ends at the boundary of stage, as a kill ends it there.
func stopBefore(t *testing.T, stage string, run func()) {
	t.Helper()
	kept := boundary
	boundary = func(name string) {
		if name == stage {
			panic(stage)
		}
	}
	defer func() {
		boundary = kept
		switch r := recover(); r {
		case stage:
		case nil:
			t.Fatalf("the Update did not reach %s", stage)
		default:
			panic(r)
		}
	}()
	run()
}

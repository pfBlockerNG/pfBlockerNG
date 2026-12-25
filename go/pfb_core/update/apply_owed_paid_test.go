package update

import (
	"path/filepath"
	"strings"
	"testing"
)

// Scenario: another Update succeeds before the apply that is owed (issue #5909)
//
//	Given an apply that follows a changed CIDR limit, and that is stopped before it parsed the feeds again, or just after
//	When another Update runs and applies: a scheduled one with another feed due, or a forced download, which leaves out the feeds set to Never
//	Then the apply stays owed as long as a list was not made with the settings of its feed;
//	When the owed apply runs
//	Then the set holds the members of the new lists, and nothing is owed any more.
func TestAnotherUpdatePaysTheOwedApplyOnlyWhenNoListDiffers(t *testing.T) {
	const oldSet, newSet = "93.184.216.0/22 93.184.220.1", "93.184.216.0 93.184.217.1 93.184.220.1"
	scheduled := Request{Trigger: "scheduled", Feeds: []string{"dnsbl:D"}}
	for _, tc := range []struct {
		name, frequency, stop string
		next                  Request
		set                   string
		owed                  bool
	}{
		{"a scheduled Update, nothing parsed", "01hour", "ip", scheduled, oldSet, true},
		{"a scheduled Update, all parsed", "01hour", "publish-ip", scheduled, newSet, false},
		{"a forced download, nothing parsed", "Never", "ip", Request{Trigger: "manual", Scope: "both", Force: "download"}, oldSet, true},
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
			check("after the other Update", tc.set, tc.owed)
			must(t, fx, Request{Trigger: "apply"}, 3000, false)
			check("after the next apply", newSet, false)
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
		if recover() != stage {
			t.Fatalf("the Update did not reach %s", stage)
		}
	}()
	run()
}

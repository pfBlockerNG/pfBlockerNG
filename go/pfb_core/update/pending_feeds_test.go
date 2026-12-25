package update

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Issue #5486: a changed feed stays pending until an Update that built it ran to its settle.

// leavePending publishes the fixture's feeds, changes A's source and runs a scheduled Update that names A, whose apply defers: A
// is left pending.
func leavePending(t *testing.T, fx *loopFixture) {
	t.Helper()
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	touch(t, filepath.Join(fx.src, "A.txt"), "93.184.216.5\n")
	touch(t, filepath.Join(fx.applyDir, "exit"), "75")
	if _, err := fx.run(t, Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}}); !errors.Is(err, ErrDeferred) {
		t.Fatalf("the scheduled Update = %v, want it deferred", err)
	}
	succeedApply(t, fx)
	if pending := readUpdaterState(fx.state).PendingFeeds; !slices.Contains(pending, "ipv4:A_v4") {
		t.Fatalf("after the deferred Update: pending %q, want A", pending)
	}
}

// Scenario: an apply Update whose apply or build does not succeed leaves the feed pending
//
//	Given a changed feed A left pending
//	When the apply Update's apply defers (exit 75), refuses its request (exit 2) or fails (exit 1), or its
//	build or its settle fails
//	Then A is still pending
//	When the next apply Update runs to its settle
//	Then it builds A and nothing is pending any more
func TestAnApplyUpdateThatDoesNotSucceedLeavesTheFeedPending(t *testing.T) {
	for _, tc := range []struct {
		name     string
		fail     func(t *testing.T, fx *loopFixture)
		mend     func(t *testing.T, fx *loopFixture)
		deferred bool
		unbuilt  bool
	}{
		{"the apply defers", func(t *testing.T, fx *loopFixture) { touch(t, filepath.Join(fx.applyDir, "exit"), "75") },
			func(t *testing.T, fx *loopFixture) { succeedApply(t, fx) }, true, false},
		{"the apply refuses its request", func(t *testing.T, fx *loopFixture) { touch(t, filepath.Join(fx.applyDir, "exit"), "2") },
			func(t *testing.T, fx *loopFixture) { succeedApply(t, fx) }, false, false},
		{"the apply fails", func(t *testing.T, fx *loopFixture) { touch(t, filepath.Join(fx.applyDir, "exit"), "1") },
			func(t *testing.T, fx *loopFixture) { succeedApply(t, fx) }, false, false},
		{"the build fails", func(t *testing.T, fx *loopFixture) {
			prev := boundary
			t.Cleanup(func() { boundary = prev })
			boundary = func(name string) {
				if name == "publish-ip" { // the store cannot save its index: the IP sets are not published
					mkdirs(t, filepath.Join(fx.store, "index.json.tmp", "x"))
				}
			}
		}, func(t *testing.T, fx *loopFixture) {
			boundary = func(string) {}
			if err := os.RemoveAll(filepath.Join(fx.store, "index.json.tmp")); err != nil {
				t.Fatal(err)
			}
		}, false, true},
		{"the settle fails", func(t *testing.T, fx *loopFixture) {
			prev := boundary
			t.Cleanup(func() { boundary = prev })
			boundary = func(name string) {
				if name == "settle" { // the store cannot save its index: what the apply applied is not settled
					mkdirs(t, filepath.Join(fx.store, "index.json.tmp", "x"))
				}
			}
		}, func(t *testing.T, fx *loopFixture) {
			boundary = func(string) {}
			if err := os.RemoveAll(filepath.Join(fx.store, "index.json.tmp")); err != nil {
				t.Fatal(err)
			}
		}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newLoopFixture(t)
			leavePending(t, fx)
			touch(t, filepath.Join(fx.src, "A.txt"), "93.184.216.6\n")
			tc.fail(t, fx)
			_, err := fx.run(t, Request{Trigger: "apply"})
			if err == nil || errors.Is(err, ErrDeferred) != tc.deferred {
				t.Fatalf("the apply Update = %v, want an error (deferred %t)", err, tc.deferred)
			}
			if pending := readUpdaterState(fx.state).PendingFeeds; !slices.Contains(pending, "ipv4:A_v4") {
				t.Fatalf("after %s: pending %q, want A", tc.name, pending)
			}
			if got := storeMembers(t, fx.storeOf(), "ip-set/Abuse/ipv4"); slices.Contains(got, "93.184.216.6") == tc.unbuilt {
				t.Fatalf("after %s: %q, want A's second change built: %t", tc.name, got, !tc.unbuilt)
			}
			tc.mend(t, fx)
			touch(t, filepath.Join(fx.src, "A.txt"), "93.184.216.7\n") // so that an earlier build does not hide a missing one
			if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
				t.Fatal(err)
			}
			if got := storeMembers(t, fx.storeOf(), "ip-set/Abuse/ipv4"); !slices.Contains(got, "93.184.216.7") {
				t.Errorf("after the next apply Update: %q, want A's change built", got)
			}
			if pending := readUpdaterState(fx.state).PendingFeeds; len(pending) != 0 {
				t.Errorf("after the next apply Update: pending %q, want none", pending)
			}
		})
	}
}

// Scenario: an Update that does not build the pending feed leaves it pending
//
//	Given a changed feed A left pending
//	When a manual Update of the DNSBL scope runs, a manual Update that parses the saved downloads again (which builds no pending
//	feed), or the package is switched off and its apply runs
//	Then A is still pending
func TestAnUpdateThatDoesNotBuildThePendingFeedLeavesItPending(t *testing.T) {
	for _, tc := range []struct {
		name string
		off  bool
		req  Request
	}{
		{"a manual Update of the DNSBL scope", false, Request{Trigger: "manual", Scope: "dnsbl", Force: "none"}},
		{"a manual Update that parses again", false, Request{Trigger: "manual", Scope: "both", Force: "parse"}},
		{"the apply of a switched-off package", true, Request{Trigger: "apply"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newLoopFixture(t)
			leavePending(t, fx)
			fx.settings["ingest"]["packageDisabled"] = tc.off
			fx.reply(t)
			if _, err := fx.run(t, tc.req); err != nil {
				t.Fatal(err)
			}
			if pending := readUpdaterState(fx.state).PendingFeeds; !slices.Contains(pending, "ipv4:A_v4") {
				t.Errorf("after %s: pending %q, want A", tc.name, pending)
			}
		})
	}
}

// Scenario: a scheduled Update builds the pending feed too
//
//	Given a changed feed A left pending
//	When a scheduled Update that names B runs
//	Then it builds A as well, and nothing is pending any more
func TestAScheduledUpdateBuildsThePendingFeed(t *testing.T) {
	fx := newLoopFixture(t)
	leavePending(t, fx)
	touch(t, filepath.Join(fx.src, "A.txt"), "93.184.216.7\n") // so that the deferred build does not hide a missing one
	if _, err := fx.run(t, Request{Trigger: "scheduled", Feeds: []string{"ipv4:B_v4"}}); err != nil {
		t.Fatal(err)
	}
	if got := storeMembers(t, fx.storeOf(), "ip-set/Abuse/ipv4"); !slices.Contains(got, "93.184.216.7") {
		t.Errorf("after the scheduled Update: %q, want A built", got)
	}
	if pending := readUpdaterState(fx.state).PendingFeeds; len(pending) != 0 {
		t.Errorf("after the scheduled Update: pending %q, want none", pending)
	}
}

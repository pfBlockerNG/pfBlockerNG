package update

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Issue #5486: a download held back outside the apply window waits for an apply in the Updater's own state, whatever the
// platform records of it, so that Core's scheduler starts the apply Update once the window opens. Only an Update that builds
// the held feeds pays it, so feeds that stay pending after such an Update ask for no apply of their own: no apply Update
// follows another every quarter hour.

// held is whether the Updater's state records work held back for the apply; a state that cannot be read fails the test.
func held(t *testing.T, fx *loopFixture) bool {
	t.Helper()
	var st map[string]any
	b, err := os.ReadFile(filepath.Join(fx.state, updaterStateName))
	if err == nil {
		err = json.Unmarshal(b, &st)
	}
	if err != nil {
		t.Fatalf("the Updater's state cannot be read: %v", err)
	}
	return st["applyHeld"] == true
}

// holdBack publishes the fixture's feeds, changes A's source and runs a scheduled Update that names A outside the apply
// window: A is held back for the apply. The window is left closed.
func holdBack(t *testing.T, fx *loopFixture) {
	t.Helper()
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	if held(t, fx) {
		t.Fatal("before: a download is held back after a manual Update that built every feed")
	}
	touch(t, filepath.Join(fx.src, "A.txt"), "93.184.216.5\n")
	fx.settings["ingest"]["applyWindow"] = outsideWindow(t)
	fx.reply(t)
	if _, err := fx.run(t, Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}}); err != nil {
		t.Fatal(err)
	}
	if pending := readUpdaterState(fx.state).PendingFeeds; !slices.Contains(pending, "ipv4:A_v4") || !held(t, fx) {
		t.Fatalf("after the scheduled Update outside the window: pending %q, held %t; want A pending and held", pending, held(t, fx))
	}
}

// openWindow removes the apply window: an empty one is always open.
func openWindow(t *testing.T, fx *loopFixture) {
	t.Helper()
	delete(fx.settings["ingest"], "applyWindow")
	fx.reply(t)
}

// Scenario: a download held back outside the window waits for the apply Update, which pays it
//
//	Given a published feed A whose source changed, and a scheduled Update outside the apply window that named it
//	When the window opens and the apply Update runs
//	Then it builds A and nothing is held back any more
func TestAHeldBackDownloadWaitsForTheApplyUpdate(t *testing.T) {
	fx := newLoopFixture(t)
	holdBack(t, fx)
	openWindow(t, fx)
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	if got := storeMembers(t, fx.storeOf(), "ip-set/Abuse/ipv4"); !slices.Contains(got, "93.184.216.5") {
		t.Errorf("after the apply Update: %q, want A's held-back change built", got)
	}
	if held(t, fx) || len(readUpdaterState(fx.state).PendingFeeds) != 0 {
		t.Errorf("after the apply Update: held %t, pending %q; want neither", held(t, fx), readUpdaterState(fx.state).PendingFeeds)
	}
}

// Scenario: a feed the apply Update cannot build stays pending, and asks for no apply again
//
//	Given a download of A held back outside the window
//	And A then waits for a value of a credential set that does not exist, which no Update can build it without
//	When the window opens and the apply Update runs
//	Then A stays pending, and nothing is held back: the next quarter hour asks for no apply
func TestAFeedTheApplyCannotBuildIsNoLongerHeldBack(t *testing.T) {
	fx := newLoopFixture(t)
	holdBack(t, fx)
	groupOf(fx, "feeds/ipv4")["feeds"].([]any)[0].(map[string]any)["credential"] = "vendor"
	openWindow(t, fx)
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	if pending := readUpdaterState(fx.state).PendingFeeds; !slices.Contains(pending, "ipv4:A_v4") || held(t, fx) {
		t.Errorf("after the apply Update: pending %q, held %t; want A pending and nothing held back", pending, held(t, fx))
	}
}

// Scenario: an Update that does not build the held-back feed leaves it held back
//
//	Given a download of A held back outside the window
//	When the window opens and a manual Update of the DNSBL scope runs, a manual Update that parses the saved downloads
//	again (which builds no pending feed), or the package is switched off and its apply runs
//	Then A is still held back for the apply
func TestAnUpdateThatDoesNotBuildTheHeldBackFeedLeavesItHeldBack(t *testing.T) {
	for _, tc := range []struct {
		name string
		prep func(fx *loopFixture)
		req  Request
	}{
		{"a manual Update of the DNSBL scope", func(*loopFixture) {}, Request{Trigger: "manual", Scope: "dnsbl", Force: "none"}},
		{"a manual Update that parses again", func(*loopFixture) {}, Request{Trigger: "manual", Scope: "both", Force: "parse"}},
		{"the apply of a switched-off package", func(fx *loopFixture) { fx.settings["ingest"]["packageDisabled"] = true }, Request{Trigger: "apply"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newLoopFixture(t)
			holdBack(t, fx)
			tc.prep(fx)
			openWindow(t, fx)
			if _, err := fx.run(t, tc.req); err != nil {
				t.Fatal(err)
			}
			if pending := readUpdaterState(fx.state).PendingFeeds; !slices.Contains(pending, "ipv4:A_v4") || !held(t, fx) {
				t.Errorf("after %s: pending %q, held %t; want A pending and held back", tc.name, pending, held(t, fx))
			}
		})
	}
}

// Scenario: a scheduled Update inside the window that builds the held-back feed pays it too
//
//	Given a download of A held back outside the window
//	When the window opens and a scheduled Update that names B runs
//	Then it builds A as well, and nothing is held back any more
func TestAScheduledUpdateThatBuildsTheHeldBackFeedPaysIt(t *testing.T) {
	fx := newLoopFixture(t)
	holdBack(t, fx)
	openWindow(t, fx)
	if _, err := fx.run(t, Request{Trigger: "scheduled", Feeds: []string{"ipv4:B_v4"}}); err != nil {
		t.Fatal(err)
	}
	if got := storeMembers(t, fx.storeOf(), "ip-set/Abuse/ipv4"); !slices.Contains(got, "93.184.216.5") {
		t.Errorf("after the scheduled Update: %q, want A's held-back change built", got)
	}
	if held(t, fx) || len(readUpdaterState(fx.state).PendingFeeds) != 0 {
		t.Errorf("after the scheduled Update: held %t, pending %q; want neither", held(t, fx), readUpdaterState(fx.state).PendingFeeds)
	}
}

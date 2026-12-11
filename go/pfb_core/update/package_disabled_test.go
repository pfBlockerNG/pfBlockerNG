package update

// Issue #4563 (owner, 2026-12-11): while pfBlockerNG's master switch is off, Core runs no Update. The settings carry the
// switch as ingest.packageDisabled; the save that turns the package off still gets its apply, which takes the package down.

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
)

// switchedOff is fx with pfBlockerNG's master switch off.
func switchedOff(t *testing.T, fx *loopFixture) {
	t.Helper()
	fx.settings["ingest"]["packageDisabled"] = true
	fx.reply(t)
}

// Scenario: an Update that is no apply, while the package is off.
//
// GIVEN pfBlockerNG's master switch is off
// WHEN a scheduled, retry or manual Update runs
// THEN it ends skipped after the snapshot, says why, publishes nothing and runs no apply.
func TestAnUpdateThatIsNoApplyIsSkippedWhileThePackageIsOff(t *testing.T) {
	for _, req := range []Request{{Trigger: "scheduled"}, {Trigger: "retry"}, manual()} {
		t.Run(req.Trigger, func(t *testing.T) {
			fx := newLoopFixture(t)
			switchedOff(t, fx)
			seen := recordBoundaries(t)
			if _, err := fx.run(t, req); !errors.Is(err, ErrDeferred) {
				t.Fatalf("run = %v, want ErrDeferred (skipped)", err)
			}
			if !slices.Equal(*seen, []string{"snapshot"}) {
				t.Errorf("boundaries:\n have %q\n want %q", *seen, []string{"snapshot"})
			}
			if n := fx.applyRuns(t); n != 0 {
				t.Errorf("apply runs = %d, want 0", n)
			}
			if ids, err := fx.storeOf().IDs(""); err != nil || len(ids) != 0 {
				t.Errorf("store ids = %q (%v), want none published", ids, err)
			}
			if text := logText(t, fx.log); !strings.Contains(text, "the Update is skipped: pfBlockerNG is disabled") {
				t.Errorf("update.log = %q, want the skip and its reason", text)
			}
		})
	}
}

// Scenario: the apply of the save that turns the package off.
//
// GIVEN a manual Update published and applied ip-set/Abuse/ipv4, and a new IP group no Update built yet
// WHEN the master switch is off and an apply Update runs
// THEN the apply runs once and succeeds, its request lists no IP resource and no removal, and nothing is built
// AND WHEN the switch is on again and a scheduled Update runs
// THEN the apply is requested to load ip-set/Abuse/ipv4 again: the switched-off apply took it down.
func TestTheApplyOfASwitchedOffPackageListsNoIPSetAndBuildsNothing(t *testing.T) {
	fx := newLoopFixture(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(requestIDs(fx.request(t)), "ip-set/Abuse/ipv4") {
		t.Fatalf("precondition: the manual Update's apply was not requested to load ip-set/Abuse/ipv4: %q", requestIDs(fx.request(t)))
	}
	touch(t, filepath.Join(fx.src, "N.txt"), "93.184.218.1\n")
	fx.settings["feeds/ipv4"]["groups"] = append(fx.settings["feeds/ipv4"]["groups"].([]any), map[string]any{"name": "New",
		"action": "Deny_Inbound", "listClass": "deny", "updateFrequency": "01hour",
		"feeds": []any{map[string]any{"header": "N", "state": "enabled", "format": "auto", "url": "file://" + filepath.Join(fx.src, "N.txt")}}})
	switchedOff(t, fx)
	runs := fx.applyRuns(t)

	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatalf("apply Update = %v, want success", err)
	}
	if n := fx.applyRuns(t); n != runs+1 {
		t.Fatalf("apply runs = %d, want %d: the switched-off package still gets its apply", n, runs+1)
	}
	req := fx.request(t)
	if ids := requestIDs(req); len(ids) != 0 {
		t.Errorf("request resources = %q, want none while the package is off", ids)
	}
	if removed, _ := req["removed"].([]any); len(removed) != 0 {
		t.Errorf("request removals = %v, want none while the package is off", removed)
	}
	if _, err := fx.storeOf().Get("ip-set/New/ipv4", nil); !errors.Is(err, resources.ErrNotFound) {
		t.Errorf("ip-set/New/ipv4: %v, want not found: nothing is built while the package is off", err)
	}

	fx.settings["ingest"]["packageDisabled"] = false
	fx.reply(t)
	if _, err := fx.run(t, Request{Trigger: "scheduled"}); err != nil {
		t.Fatalf("scheduled Update after the switch is on = %v, want success", err)
	}
	if ids := requestIDs(fx.request(t)); !slices.Contains(ids, "ip-set/Abuse/ipv4") {
		t.Errorf("request resources after the switch is on = %q, want ip-set/Abuse/ipv4 again", ids)
	}
}

// Scenario: turning the package off takes effect at once (owner, 2026-12-11: the apply window paces Updates, it does not
// delay switching the package off).
//
// GIVEN the master switch is off and an apply window that does not hold now
// WHEN an apply Update runs
// THEN the apply runs with no IP resource, not with the pending mark alone.
func TestTheApplyOfASwitchedOffPackageRunsOutsideTheApplyWindow(t *testing.T) {
	fx := newLoopFixture(t)
	now := time.Date(2026, 12, 11, 10, 30, 0, 0, time.Local)
	prev := loopNow
	t.Cleanup(func() { loopNow = prev })
	loopNow = func() time.Time { return now }
	fx.settings["ingest"]["applyWindow"] = fmt.Sprintf("%02d:00-%02d:00", now.Hour()+2, now.Hour()+3)
	switchedOff(t, fx)
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatalf("apply Update = %v, want success", err)
	}
	req := fx.request(t)
	if req["pendingOutsideWindow"] == true || len(requestIDs(req)) != 0 {
		t.Errorf("request = %v, want the apply itself, with no IP resource, outside the window", req)
	}
}

package update

// Issue #4563 (owner, 2026-12-11): while pfBlockerNG's master switch is off, Core runs no Update. The settings carry the
// switch as ingest.packageDisabled; the save that turns the package off still gets its apply, which takes the package down.

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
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

// Scenario: a removal no apply took yet, while the package is off.
//
// GIVEN the IP group Abuse was published, then left the settings, and the apply that should have removed its set deferred
// WHEN the master switch is off and an apply Update runs
// THEN its request lists no removal
// AND WHEN the switch is on again and a scheduled Update runs
// THEN the apply is requested to remove ip-set/Abuse/ipv4.
func TestTheApplyOfASwitchedOffPackageLeavesAPendingRemovalForLater(t *testing.T) {
	fx := newLoopFixture(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	fx.settings["feeds/ipv4"]["groups"] = []any{}
	fx.reply(t)
	touch(t, filepath.Join(fx.applyDir, "exit"), "75")
	if _, err := fx.run(t, Request{Trigger: "apply"}); !errors.Is(err, ErrDeferred) {
		t.Fatalf("run = %v, want ErrDeferred", err)
	}
	if err := os.Remove(filepath.Join(fx.applyDir, "exit")); err != nil {
		t.Fatal(err)
	}
	if removed, err := fx.storeOf().RemovedIDs("ip-set/"); err != nil || !slices.Contains(removed, "ip-set/Abuse/ipv4") {
		t.Fatalf("precondition: the store's removals = %q (%v), want ip-set/Abuse/ipv4", removed, err)
	}

	switchedOff(t, fx)
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatalf("apply Update = %v, want success", err)
	}
	if removed, _ := fx.request(t)["removed"].([]any); len(removed) != 0 {
		t.Errorf("request removals = %v, want none while the package is off", removed)
	}
	if _, _, _, err := fx.storeOf().AppliedMembers("ip-set/Abuse/ipv4"); !errors.Is(err, resources.ErrNotFound) {
		t.Errorf("the set to remove, once the package is taken down: %v, want the firewall to have none", err)
	}

	fx.settings["ingest"]["packageDisabled"] = false
	fx.reply(t)
	if _, err := fx.run(t, Request{Trigger: "scheduled"}); err != nil {
		t.Fatalf("scheduled Update after the switch is on = %v, want success", err)
	}
	if removed, _ := fx.request(t)["removed"].([]any); !slices.Contains(removed, any("ip-set/Abuse/ipv4")) {
		t.Errorf("request removals after the switch is on = %v, want ip-set/Abuse/ipv4", removed)
	}
}

// Scenario (#4300): what LookupListed says the firewall has follows the applies, not the switch.
//
// GIVEN a manual Update applied ip-set/Abuse/ipv4
// WHEN the master switch is off THEN the firewall has the set until the apply that takes the package down succeeded, and none after it
// AND WHEN the switch is on again THEN it has the set once an apply loaded it, which one of the DNSBL's scope does not.
func TestTheStoreFollowsThePackageOffAndOnAsApplied(t *testing.T) {
	fx := newLoopFixture(t)
	abuse := func(off bool) string {
		t.Helper()
		addr := netip.MustParseAddr("93.184.216.1")
		says, _, err := SetsHolding(t.Context(), fx.storeOf(), fx.state, off, []netip.Addr{addr}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range says[addr] {
			if s.Table == "pfB_Abuse_v4" {
				return s.State + s.Reason
			}
		}
		return ""
	}
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	switchedOff(t, fx)
	touch(t, filepath.Join(fx.applyDir, "exit"), "1")
	if _, err := fx.run(t, Request{Trigger: "apply"}); err == nil {
		t.Fatal("the apply that takes the package down did not fail")
	}
	if got := abuse(true); got != SetHeld {
		t.Errorf("off, and the apply failed: %q, want %q", got, SetHeld)
	}
	if err := os.Remove(filepath.Join(fx.applyDir, "exit")); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	if got := abuse(true); got != "" {
		t.Errorf("off, and applied: %q, want no set", got)
	}
	fx.settings["ingest"]["packageDisabled"] = false
	fx.reply(t)
	dnsbl := manual()
	dnsbl.Scope = "dnsbl"
	if _, err := fx.run(t, dnsbl); err != nil {
		t.Fatal(err)
	}
	if got := abuse(false); got != SetUnknown+ReasonNotApplied {
		t.Errorf("on again, and only the DNSBL applied: %q, want it not applied", got)
	}
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	if got := abuse(false); got != SetHeld {
		t.Errorf("on again, and applied: %q, want %q", got, SetHeld)
	}
}

// Scenario (#4300): a store whose index is damaged, which the Update repairs, does not fail the apply that takes the package down.
func TestADamagedStoreDoesNotFailTheApplyOfASwitchedOffPackage(t *testing.T) {
	fx := newLoopFixture(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	touch(t, filepath.Join(fx.store, "index.json"), "{damaged")
	switchedOff(t, fx)
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Errorf("apply Update = %v, want success", err)
	}
}

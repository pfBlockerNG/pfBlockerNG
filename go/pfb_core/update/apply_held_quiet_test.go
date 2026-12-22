package update

import (
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Issue #5486: an Update that decides there is nothing to do leaves the flag as it found it, and a scheduled Update inside the
// window builds the work held back for the apply though nothing changed, as it does for an owed apply.

// Scenario: an Update with nothing to do outside the window holds nothing back, and lets go of nothing held back
//
//	Given a published box with nothing held back
//	When a scheduled Update with nothing due runs outside the window
//	Then nothing is held back
//	Given a TOP1M whitelist held back outside the window, with no feed pending
//	When a scheduled Update with nothing due runs outside the window
//	Then the whitelist is still held back
func TestAnUpdateWithNothingToDoLeavesTheFlagAsItIs(t *testing.T) {
	fx := newLoopFixture(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	fx.settings["ingest"]["applyWindow"] = outsideWindow(t)
	fx.reply(t)
	if _, err := fx.run(t, Request{Trigger: "scheduled"}); err != nil {
		t.Fatal(err)
	}
	if held(t, fx) {
		t.Error("a scheduled Update with nothing due outside the window held work back")
	}

	fx = holdBackTop1M(t)
	if _, err := fx.run(t, Request{Trigger: "scheduled"}); err != nil {
		t.Fatal(err)
	}
	if !held(t, fx) {
		t.Error("a scheduled Update with nothing due let go of the held-back TOP1M whitelist")
	}
}

// Scenario: a scheduled Update inside the window builds held-back work though nothing changed
//
//	Given a TOP1M whitelist held back outside the window, with no feed pending
//	When the window opens and a scheduled Update runs for an Extra that is due and finds no change
//	Then it builds the whitelist and nothing is held back any more
func TestAScheduledUpdateInsideTheWindowBuildsHeldBackWork(t *testing.T) {
	fx := holdBackTop1M(t)
	openWindow(t, fx)
	if _, err := fx.run(t, Request{Trigger: "scheduled", Extras: []string{"extra:dcc"}}); err != nil {
		t.Fatal(err)
	}
	if got := storeMembers(t, fx.storeOf(), dnsbl.Top1mID); !slices.Equal(got, []string{"new.com", "next.com"}) {
		t.Errorf("after the scheduled Update dnsbl/top1m = %q, want the held-back whitelist built", got)
	}
	if held(t, fx) {
		t.Error("after the scheduled Update the TOP1M whitelist is still held back")
	}
}

package update

import (
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// Issue #5991: the apply window is gone. One an earlier version stored holds nothing back.
//
// Scenario: settings that still hold a window
//
//	Given a published feed A whose source changed, and stored settings with an apply window that does not hold now
//	When a scheduled Update names A
//	Then it builds A and applies it, and nothing stays pending
func TestAStoredApplyWindowHoldsNothingBack(t *testing.T) {
	fx := newLoopFixture(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	touch(t, filepath.Join(fx.src, "A.txt"), "93.184.216.5\n")
	hour := (time.Now().Hour() + 12) % 24
	fx.settings["ingest"]["applyWindow"] = fmt.Sprintf("%02d:00-%02d:01", hour, hour)
	fx.reply(t)

	if _, err := fx.run(t, Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}}); err != nil {
		t.Fatal(err)
	}

	if got := storeMembers(t, fx.storeOf(), "ip-set/Abuse/ipv4"); !slices.Contains(got, "93.184.216.5") {
		t.Errorf("ip-set/Abuse/ipv4 = %q, want A's change built", got)
	}
	if ids := requestIDs(fx.request(t)); !slices.Contains(ids, "ip-set/Abuse/ipv4") {
		t.Errorf("the apply was asked to load %q, want ip-set/Abuse/ipv4 among them", ids)
	}
	if pending := readUpdaterState(fx.state).PendingFeeds; len(pending) != 0 {
		t.Errorf("pending feeds %q, want none", pending)
	}
}

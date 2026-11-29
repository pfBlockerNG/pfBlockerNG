package worklist

import (
	"os"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedstage"
)

// An apply builds a feed of the settings that has no list yet, though no Update left it pending: a group a page save or an
// HA receive added has none, and the apply that follows must download it, as the pending apply of the PHP pass did. Without
// this the apply publishes the group's set empty, and its rule enforces only the placeholder (issue #3977).
func TestApplyBuildsAFeedWithoutItsList(t *testing.T) {
	f := newFixture(t, "http://feed.example/list.txt")
	if err := os.Remove(f.path(".parsed.ip")); err != nil {
		t.Fatal(err)
	}
	plan := build(t, f.input(Input{Trigger: "apply"}))
	item := onlyItem(t, plan)
	if item.Stopped != "" || item.Change.Verdict != feedstage.VerdictChanged {
		t.Errorf("item %+v, want the feed run as changed", item)
	}
	if len(plan.PendingFeeds) != 0 {
		t.Errorf("pending feeds %v, want none: the apply builds the feed", plan.PendingFeeds)
	}
}

// An apply leaves a feed whose list stands, and that no Update left pending, to the schedule: it reads no feed it need not.
func TestApplyLeavesAFeedWithItsListAlone(t *testing.T) {
	f := newFixture(t, "http://feed.example/list.txt")
	if plan := build(t, f.input(Input{Trigger: "apply"})); len(plan.Items) != 0 || len(plan.PendingFeeds) != 0 {
		t.Errorf("plan %+v, want no item and nothing pending", plan)
	}
}

package worklist

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

// Scenario: a download that an earlier check kept is no check of its own (issue #5886)
//
//	Given a scheduled check outside the apply window that found the feed changed and kept the new file
//	When the apply builds the feed from it THEN its source is not asked and has not answered this Update;
//	When a forced download asks the source THEN it has.
func TestAKeptProbeBodyIsNoAnswerOfItsSource(t *testing.T) {
	f, hits, _ := keptFixture(t, func(*fixture) {})
	in := f.input(named())
	in.InWindow = false
	plan := build(t, in)
	if plan.Decision != Pending || !present(f.path(".probe")) {
		t.Fatalf("before: expected the change left to the apply and its file kept, actual %+v", plan)
	}
	asked := hits.Load()
	if _, results := f.update(t, Input{Trigger: "apply", PendingFeeds: plan.PendingFeeds}); len(results) != 1 ||
		results[0].Disposition != "changed" || results[0].Answered || hits.Load() != asked {
		t.Errorf("the apply: expected the feed built without a request and no answer, actual %+v after %d", results, hits.Load()-asked)
	}
	if _, results := f.update(t, Input{Trigger: "manual", Scope: "ip", Force: "download"}); len(results) != 1 || !results[0].Answered {
		t.Errorf("a forced download: expected an answer, actual %+v", results)
	}
}

// WHEN only some names of a domain list resolve THEN its source did not answer in full; WHEN all do THEN it did.
func TestAPartlyResolvedFeedDidNotAnswerInFull(t *testing.T) {
	for _, partial := range []bool{true, false} {
		f := newFixture(t, "one.example,two.example")
		f.row()["format"] = "whois"
		f.stage.Fetcher.Lookup = func(_ context.Context, _, host string) ([]netip.Addr, error) {
			if partial && host == "two.example" {
				return nil, errors.New("no answer")
			}
			return []netip.Addr{netip.MustParseAddr("203.0.113.1")}, nil
		}
		if _, results := f.update(t, Input{Trigger: "manual", Scope: "ip", Force: "download"}); len(results) != 1 || results[0].Answered == partial {
			t.Errorf("partial %v: actual %+v", partial, results)
		}
	}
}

package worklist

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

// Scenario: a download that an earlier check kept is no check of its own (issue #5886)
//
//	Given a scheduled check that found the feed changed and kept the new file, whose Update then ended before it built the feed
//	When an apply builds the feed from it THEN its source is not asked and has not answered this Update;
//	When a forced download asks the source THEN it has.
func TestAKeptProbeBodyIsNoAnswerOfItsSource(t *testing.T) {
	f, hits, _ := keptFixture(t, func(*fixture) {})
	if plan := build(t, f.input(named())); plan.Decision != Now || !present(f.path(".probe")) {
		t.Fatalf("before: expected the change found and its file kept, actual %+v", plan)
	}
	asked := hits.Load()
	if _, results := f.update(t, Input{Trigger: "apply", PendingFeeds: []string{"ipv4:A_v4"}}); len(results) != 1 ||
		results[0].Disposition != "changed" || results[0].Answered || hits.Load() != asked {
		t.Errorf("the apply: expected the feed built without a request and no answer, actual %+v after %d", results, hits.Load()-asked)
	}
	if _, results := f.update(t, Input{Trigger: "manual", Scope: "ip", Force: "download"}); len(results) != 1 || !results[0].Answered {
		t.Errorf("a forced download: expected an answer, actual %+v", results)
	}
}

// WHEN a scheduled check finds that the source changed, and the feed is built from the file it kept
// THEN the source answered the check, and is not asked a second time (issue #5886).
func TestAChangedProbeIsAnAnswerOfItsSource(t *testing.T) {
	f, hits, _ := keptFixture(t, func(*fixture) {})
	before := hits.Load()
	plan, results := f.update(t, named())
	if len(plan.Items) != 1 || !plan.Items[0].Probed || plan.Items[0].Outcome != OutcomeSuccess {
		t.Errorf("the check: actual %+v", plan.Items)
	}
	if len(results) != 1 || !results[0].SourceChanged || hits.Load() != before+1 {
		t.Errorf("the feed: actual %+v after %d requests, expected one", results, hits.Load()-before)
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

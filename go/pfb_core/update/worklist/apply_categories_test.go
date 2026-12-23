package worklist

import (
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedstage"
)

// Issue #5500: a Blacklist download held back outside the apply window is built by the apply Update, as a scheduled Update
// inside the window builds it.

// Scenario: an apply builds the categories of a provider downloaded anew
//
//	Given published category lists of a selected provider
//	When an apply runs without the provider's update marker, and then with it
//	Then without it no category is run; with it both categories are built as changed, carrying the marker to consume
func TestAnApplyBuildsTheCategoriesOfANewDownload(t *testing.T) {
	c := newCategoryFixture(t)
	c.publish(t)
	in := c.in
	in.Trigger = "apply"
	if got := categories(build(t, in)); len(got) != 0 {
		t.Fatalf("without a marker: categories %+v, want none: a category not downloaded anew is left alone", got)
	}
	writeFile(t, c.marker(), "")
	plan := build(t, in)
	got := categories(plan)
	if plan.Decision != Now || len(got) != 2 {
		t.Fatalf("with a marker: decision %q, categories %+v, want now with both categories", plan.Decision, got)
	}
	for name, item := range got {
		if item.Stopped != "" || item.Change.Verdict != feedstage.VerdictChanged || item.Outcome != "" || item.Marker != c.marker() {
			t.Errorf("%s: %+v, want changed, no outcome, the marker %q", name, item, c.marker())
		}
	}
	if len(plan.PendingFeeds) != 0 {
		t.Errorf("pending = %q, want none: a category is never a pending feed", plan.PendingFeeds)
	}
}

// Scenario: an apply keeps the marker of a provider with a category it cannot run
//
//	Given a provider downloaded anew whose category ads has a name a configured DNSBL feed holds
//	When an apply runs
//	Then ads is in the plan, stopped and carrying the marker, so that building porn-x alone does not consume it
func TestAnApplyKeepsTheMarkerOfACategoryItCannotRun(t *testing.T) {
	c := newCategoryFixture(t)
	c.publish(t)
	writeFile(t, c.marker(), "")
	in := c.in
	in.Trigger = "apply"
	in.Settings["feeds/dnsbl"] = map[string]any{"groups": []any{map[string]any{"name": "D", "action": "unbound",
		"updateFrequency": "EveryDay", "feeds": []any{map[string]any{"header": "UT1_ads", "state": "enabled", "url": "http://d.example/x"}}}}}
	got := categories(build(t, in))
	if ads := got["UT1_ads"]; ads.Stopped != "feed_name_taken" || ads.Marker != c.marker() {
		t.Errorf("UT1_ads: %+v, want stopped feed_name_taken, carrying the marker %q", ads, c.marker())
	}
	if porn := got["UT1_porn_x"]; porn.Stopped != "" || porn.Change.Verdict != feedstage.VerdictChanged || porn.Marker != c.marker() {
		t.Errorf("UT1_porn_x: %+v, want changed, carrying the marker", porn)
	}
}

// Issue #5555: a category selected after its provider's download was built is built by an apply, as a feed whose list was
// never published is, when the provider's file of it is there.

// Scenario: an apply builds a selected category that was never published
//
//	Given published categories ads and porn-x, no marker, and the categories games, whose file the provider's folder holds,
//	and absent, whose file it does not hold, selected later
//	When an apply runs, and a scheduled Update with nothing named
//	Then the apply builds games as changed, carrying no marker, and leaves absent out; the scheduled Update does nothing
func TestAnApplyBuildsASelectedCategoryNeverPublished(t *testing.T) {
	c := newCategoryFixture(t)
	c.publish(t)
	writeFile(t, filepath.Join(c.db, "UT1", "UT1_games"), "games.example\n")
	providers := c.in.Settings["schedule"]["categoryProviders"].([]any)
	providers[0].(map[string]any)["categories"] = "ads,porn-x,games,absent"
	in := c.in
	in.Trigger = "apply"
	plan := build(t, in)
	var names []string
	for _, item := range plan.Items {
		names = append(names, item.Feed.Name)
	}
	if plan.Decision != Now || len(plan.Items) != 1 {
		t.Fatalf("apply: decision %q, items %q, want now with UT1_games alone", plan.Decision, names)
	}
	if games := plan.Items[0]; games.Feed.Name != "UT1_games" || games.Stopped != "" ||
		games.Change.Verdict != feedstage.VerdictChanged || games.Marker != "" {
		t.Errorf("UT1_games: %+v, want changed, without a marker", games)
	}
	if len(plan.PendingFeeds) != 0 {
		t.Errorf("pending = %q, want none: a category is never a pending feed", plan.PendingFeeds)
	}
	in.Trigger = "scheduled"
	if plan := build(t, in); plan.Decision != Nothing {
		t.Errorf("scheduled: decision %q, want nothing: a category never published makes no Update due", plan.Decision)
	}
}

// Scenario: an apply leaves out a category never published that it cannot run
//
//	Given the category ads never published, no marker, its file in the provider's folder, and a configured DNSBL feed that
//	holds its name
//	When an apply runs
//	Then ads is not in the plan: the name belongs to the other feed
func TestAnApplyLeavesOutANeverPublishedCategoryItCannotRun(t *testing.T) {
	c := newCategoryFixture(t)
	in := c.in
	in.Trigger = "apply"
	in.Settings["schedule"]["categoryProviders"].([]any)[0].(map[string]any)["categories"] = "ads"
	if got := categories(build(t, in)); len(got) != 1 || got["UT1_ads"].Stopped != "" {
		t.Fatalf("without the other feed: categories %+v, want ads to run", got)
	}
	in.Settings["feeds/dnsbl"] = map[string]any{"groups": []any{map[string]any{"name": "D", "action": "unbound",
		"updateFrequency": "EveryDay", "feeds": []any{map[string]any{"header": "UT1_ads", "state": "enabled", "url": "http://d.example/x"}}}}}
	for _, item := range build(t, in).Items {
		if item.Feed.ID == "blacklist:UT1:ads" {
			t.Errorf("%+v is in the plan, want it left out", item)
		}
	}
}

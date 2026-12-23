package update

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Issue #5500: a Blacklist download held back outside the apply window is built by the apply Update the window's opening
// asks for (issue #5486), which consumes the provider's update marker; a category that fails keeps it, and neither asks for
// another apply.

// holdBackCategories publishes the Blacklist provider UT1 with the categories ads and porn-x by a manual Update, then leaves a
// new download of it (its lists changed and its update marker) and runs a scheduled Update outside the apply window, which
// holds the categories back. It answers the provider's update marker; the window is left closed.
func holdBackCategories(t *testing.T, fx *loopFixture) string {
	t.Helper()
	fx.settings["schedule"] = map[string]any{"categoryUpdates": true, "categoryProviders": []any{
		map[string]any{"id": "UT1", "title": "UT1", "selected": true, "categories": "ads,porn-x"}}}
	fx.reply(t)
	dir := filepath.Join(fx.db, "UT1")
	marker := filepath.Join(dir, "UT1.update")
	mkdirs(t, dir)
	touch(t, filepath.Join(dir, "UT1_ads"), "ads.example\n")
	touch(t, filepath.Join(dir, "UT1_porn_x"), "porn.example\n")
	touch(t, marker, "")
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err == nil || held(t, fx) {
		t.Fatalf("before: the manual Update left the marker (%v) or a download held back (%t)", err, held(t, fx))
	}
	touch(t, filepath.Join(dir, "UT1_ads"), "ads.example\nmore-ads.example\n")
	touch(t, marker, "")
	fx.settings["ingest"]["applyWindow"] = outsideWindow(t)
	fx.reply(t)
	if _, err := fx.run(t, Request{Trigger: "scheduled"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err != nil || !held(t, fx) {
		t.Fatalf("after the scheduled Update outside the window: marker %v, held %t; want the marker kept and held", err, held(t, fx))
	}
	return marker
}

// Scenario: Blacklist categories held back outside the window are built by the apply Update
//
//	Given a new download of UT1 held back by a scheduled Update outside the apply window
//	When the window opens and the apply Update runs
//	Then it builds the changed category, consumes the marker, and nothing is held back: the next quarter hour asks for no
//	apply, and a second apply builds no category
func TestHeldBackCategoriesAreBuiltByTheApplyUpdate(t *testing.T) {
	fx := newLoopFixture(t)
	marker := holdBackCategories(t, fx)
	before := generation(t, fx.storeOf(), dnsbl.FeedPrefix+"UT1_ads").Generation
	openWindow(t, fx)
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	if g := generation(t, fx.storeOf(), dnsbl.FeedPrefix+"UT1_ads").Generation; g <= before {
		t.Errorf("after the apply Update: UT1_ads at generation %d, want newer than %d: its new download built", g, before)
	}
	if _, err := os.Stat(marker); err == nil || held(t, fx) {
		t.Errorf("after the apply Update: marker %v, held %t; want the marker consumed and nothing held back", err, held(t, fx))
	}
	built := generation(t, fx.storeOf(), dnsbl.FeedPrefix+"UT1_ads").Generation
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	if g := generation(t, fx.storeOf(), dnsbl.FeedPrefix+"UT1_ads").Generation; g != built || held(t, fx) {
		t.Errorf("after a second apply: UT1_ads at generation %d (want %d), held %t; want nothing built again", g, built, held(t, fx))
	}
}

// Scenario: a category the apply Update cannot build keeps the marker and asks for no apply again
//
//	Given a new download of UT1 held back outside the window, whose category ads then cannot be read
//	When the window opens and the apply Update runs
//	Then the apply Update runs ads, which fails and is reported; the marker stays, for the next Update that builds, and
//	nothing is held back: the next quarter hour asks for no apply
func TestAHeldBackCategoryThatFailsKeepsItsMarkerWithoutAskingForAnotherApply(t *testing.T) {
	fx := newLoopFixture(t)
	marker := holdBackCategories(t, fx)
	if err := os.Remove(filepath.Join(fx.db, "UT1", "UT1_ads")); err != nil {
		t.Fatal(err)
	}
	openWindow(t, fx)
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	failures, err := ReadFailures(fx.state)
	if err != nil || !slices.ContainsFunc(failures, func(f Failure) bool { return f.Feed == "UT1_ads" }) {
		t.Errorf("after the apply Update: failures %+v, %v; want UT1_ads reported as failed: the apply ran it", failures, err)
	}
	if _, err := os.Stat(marker); err != nil || held(t, fx) {
		t.Errorf("after the apply Update: marker %v, held %t; want the marker kept and nothing held back", err, held(t, fx))
	}
}

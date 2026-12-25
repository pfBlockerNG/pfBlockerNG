package update

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Issue #5500: a Blacklist download that no Update has built yet (the one that made it failed) is built by the next apply
// Update, which consumes the provider's update marker; a category that fails keeps it.

// unbuiltCategories publishes the Blacklist provider UT1 with the categories ads and porn-x by a manual Update, then leaves a
// new download of it: its lists changed and its update marker, which it answers.
func unbuiltCategories(t *testing.T, fx *loopFixture) string {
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
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("before: the manual Update left the marker")
	}
	touch(t, filepath.Join(dir, "UT1_ads"), "ads.example\nmore-ads.example\n")
	touch(t, marker, "")
	return marker
}

// Scenario: the categories of a new download are built by the apply Update
//
//	Given a new download of UT1 that no Update has built
//	When the apply Update runs
//	Then it builds the changed category and consumes the marker, and a second apply builds no category
func TestTheCategoriesOfANewDownloadAreBuiltByTheApplyUpdate(t *testing.T) {
	fx := newLoopFixture(t)
	marker := unbuiltCategories(t, fx)
	before := generation(t, fx.storeOf(), dnsbl.FeedPrefix+"UT1_ads").Generation
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	if g := generation(t, fx.storeOf(), dnsbl.FeedPrefix+"UT1_ads").Generation; g <= before {
		t.Errorf("after the apply Update: UT1_ads at generation %d, want newer than %d: its new download built", g, before)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("after the apply Update the marker stands, want it consumed")
	}
	built := generation(t, fx.storeOf(), dnsbl.FeedPrefix+"UT1_ads").Generation
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	if g := generation(t, fx.storeOf(), dnsbl.FeedPrefix+"UT1_ads").Generation; g != built {
		t.Errorf("after a second apply: UT1_ads at generation %d (want %d); want nothing built again", g, built)
	}
}

// Scenario: a category the apply Update cannot build keeps the marker
//
//	Given a new download of UT1 that no Update has built, whose category ads cannot be read
//	When the apply Update runs
//	Then it runs ads, which fails and is reported; the marker stays, for the next Update that builds
func TestACategoryThatFailsKeepsItsMarker(t *testing.T) {
	fx := newLoopFixture(t)
	marker := unbuiltCategories(t, fx)
	if err := os.Remove(filepath.Join(fx.db, "UT1", "UT1_ads")); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	failures, err := ReadFailures(fx.state)
	if err != nil || !slices.ContainsFunc(failures, func(f Failure) bool { return f.Feed == "UT1_ads" }) {
		t.Errorf("after the apply Update: failures %+v, %v; want UT1_ads reported as failed: the apply ran it", failures, err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Errorf("after the apply Update: marker %v, want it kept", err)
	}
}

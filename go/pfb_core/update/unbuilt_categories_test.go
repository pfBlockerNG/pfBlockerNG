package update

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Issue #5500: a Blacklist download that no Update has built yet (the one that made it failed) is built by the next apply Update.

// unbuiltCategories publishes the categories ads and porn-x of the Blacklist provider UT1 by a manual Update, then leaves a new download of it,
// in which ads has another domain.
func unbuiltCategories(t *testing.T, fx *loopFixture) {
	t.Helper()
	fx.settings["schedule"] = map[string]any{"categoryUpdates": true, "categoryProviders": []any{
		map[string]any{"id": "UT1", "title": "UT1", "selected": true, "categories": "ads,porn-x"}}}
	fx.reply(t)
	dir := filepath.Join(fx.db, "UT1")
	mkdirs(t, dir)
	touch(t, filepath.Join(dir, "UT1_ads"), "ads.example\n")
	touch(t, filepath.Join(dir, "UT1_porn_x"), "porn.example\n")
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	touch(t, filepath.Join(dir, "UT1_ads"), "ads.example\nmore-ads.example\n")
}

// Scenario: the categories of a new download are built by the apply Update
//
//	Given a new download of UT1 that no Update has built
//	When the apply Update runs
//	Then it builds the changed category, and a second apply builds no category
func TestTheCategoriesOfANewDownloadAreBuiltByTheApplyUpdate(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	unbuiltCategories(t, fx)
	before := generation(t, fx.storeOf(), dnsbl.FeedPrefix+"UT1_ads").Generation
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	built := generation(t, fx.storeOf(), dnsbl.FeedPrefix+"UT1_ads").Generation
	if built <= before {
		t.Errorf("after the apply Update: UT1_ads at generation %d, want newer than %d: its new download built", built, before)
	}
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	if g := generation(t, fx.storeOf(), dnsbl.FeedPrefix+"UT1_ads").Generation; g != built {
		t.Errorf("after a second apply: UT1_ads at generation %d (want %d); want nothing built again", g, built)
	}
}

// Scenario: a category that the apply Update cannot build is built once its file is there
//
//	Given a new download of UT1 that no Update has built, whose category ads cannot be read
//	When the apply Update runs THEN ads fails and is reported, and its last list stays;
//	When its file is there again and another apply Update runs THEN ads is built, and its failure is over
func TestACategoryThatFailsIsBuiltOnceItsFileIsThere(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	unbuiltCategories(t, fx)
	file := filepath.Join(fx.db, "UT1", "UT1_ads")
	if err := os.Rename(file, file+".away"); err != nil {
		t.Fatal(err)
	}
	failed := func() bool {
		t.Helper()
		if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
			t.Fatal(err)
		}
		failures, err := fx.failures()
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(failures, func(f Failure) bool { return f.Feed == "UT1_ads" })
	}
	if !failed() || adsBuilt(t, fx) {
		t.Error("without its file: want UT1_ads reported as failed, and its last list")
	}
	if err := os.Rename(file+".away", file); err != nil {
		t.Fatal(err)
	}
	if failed() || !adsBuilt(t, fx) {
		t.Error("with its file: want UT1_ads built, and no failure")
	}
}

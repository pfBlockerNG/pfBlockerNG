package update

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Issue #5554: a Reload (force parse) parses a category's saved download, not the provider's new one, so it must not consume
// the provider's update marker; the next apply Update builds the new download.

// adsBuilt reports whether UT1_ads was built from the new download of unbuiltCategories, which adds more-ads.example.
func adsBuilt(t *testing.T, fx *loopFixture) bool {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(fx.db, "dnsbl", "UT1_ads.orig"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Contains(string(b), "more-ads.example")
}

// Scenario: a Reload does not discard a new download
//
//	Given a new download of UT1 that no Update has built
//	When a manual Update of both scopes with force parse runs
//	Then it parses the saved downloads, and keeps the marker; the apply Update builds the new download and
//	consumes the marker
func TestAReloadKeepsTheMarkerOfANewDownload(t *testing.T) {
	fx := newLoopFixture(t)
	marker := unbuiltCategories(t, fx)
	if _, err := fx.run(t, Request{Trigger: "manual", Scope: "both", Force: "parse"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err != nil || adsBuilt(t, fx) {
		t.Fatalf("after the Reload: marker %v, new download built %t; want the marker kept, the saved download parsed", err, adsBuilt(t, fx))
	}
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err == nil || !adsBuilt(t, fx) {
		t.Errorf("after the apply Update: marker %v, new download built %t; want it built and the marker consumed", err, adsBuilt(t, fx))
	}
}

// Scenario: a Reload that parsed one category's saved download keeps the marker for all
//
//	Given a new download of UT1 that no Update has built, and the saved download of porn-x gone
//	When a manual Update with force parse runs
//	Then porn-x is downloaded from the new file, ads parses its saved one, and the marker stays for the next build
func TestAReloadThatParsedOneSavedDownloadKeepsTheMarker(t *testing.T) {
	fx := newLoopFixture(t)
	marker := unbuiltCategories(t, fx)
	if err := os.Remove(filepath.Join(fx.db, "dnsbl", "UT1_porn_x.orig")); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.run(t, Request{Trigger: "manual", Scope: "dnsbl", Force: "parse"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(fx.db, "dnsbl", "UT1_porn_x.orig")); err != nil {
		t.Errorf("after the Reload: UT1_porn_x.orig %v, want it downloaded again", err)
	}
	if _, err := os.Stat(marker); err != nil || adsBuilt(t, fx) {
		t.Errorf("after the Reload: marker %v, new download of ads built %t; want the marker kept and ads parsed from its saved download",
			err, adsBuilt(t, fx))
	}
}

// Scenario: a Reload whose parse of the saved download fails keeps the marker
//
//	Given a new download of UT1 that no Update has built, and a saved download of ads that holds no entry the parser takes
//	When a manual Update of both scopes with force parse runs
//	Then ads fails, and the marker stays for the new download, which the Reload did not read
func TestAReloadThatFailsOnTheSavedDownloadKeepsTheMarker(t *testing.T) {
	fx := newLoopFixture(t)
	marker := unbuiltCategories(t, fx)
	touch(t, filepath.Join(fx.db, "dnsbl", "UT1_ads.orig"), "This list has been discontinued\n")
	fx.settings["schedule"]["categoryProviders"].([]any)[0].(map[string]any)["categories"] = "ads"
	fx.reply(t)
	if _, err := fx.run(t, Request{Trigger: "manual", Scope: "both", Force: "parse"}); err != nil {
		t.Fatal(err)
	}
	failures, err := ReadFailures(fx.state)
	if err != nil || !slices.ContainsFunc(failures, func(f Failure) bool { return f.Feed == "UT1_ads" }) {
		t.Fatalf("after the Reload: failures %+v, %v; want UT1_ads", failures, err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Errorf("after the Reload: marker %v, want it kept", err)
	}
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err == nil || !adsBuilt(t, fx) {
		t.Errorf("after the apply Update: marker %v, new download built %t; want it built and the marker consumed", err, adsBuilt(t, fx))
	}
}

// Scenario: a Force Update that downloads the categories consumes the marker
//
//	Given a new download of UT1 that no Update has built
//	When a manual Update of both scopes runs with force download, or with force parse once no saved download is left
//	Then it builds the new download and consumes the marker
func TestAForceThatReadsTheNewDownloadConsumesTheMarker(t *testing.T) {
	for _, force := range []string{"download", "both", "parse"} {
		t.Run(force, func(t *testing.T) {
			fx := newLoopFixture(t)
			marker := unbuiltCategories(t, fx)
			if force == "parse" {
				for _, name := range []string{"UT1_ads.orig", "UT1_porn_x.orig"} {
					if err := os.Remove(filepath.Join(fx.db, "dnsbl", name)); err != nil {
						t.Fatal(err)
					}
				}
			}
			if _, err := fx.run(t, Request{Trigger: "manual", Scope: "both", Force: force}); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(marker); err == nil || !adsBuilt(t, fx) {
				t.Errorf("after the Update: marker %v, new download built %t; want it built and the marker consumed", err, adsBuilt(t, fx))
			}
		})
	}
}

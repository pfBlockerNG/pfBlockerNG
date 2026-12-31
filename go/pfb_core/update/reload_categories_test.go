package update

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// Issue #5554: a Reload (force parse) parses a category's saved download, not the provider's new one; the next apply Update builds that.

// adsBuilt reports whether UT1_ads was built from the new download of unbuiltCategories, which adds more-ads.example.
func adsBuilt(t *testing.T, fx *loopFixture) bool {
	t.Helper()
	b, err := os.ReadFile(fx.file("dnsbl", "UT1_ads.orig"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Contains(string(b), "more-ads.example")
}

// Scenario Outline: a Reload leaves a new download to the next apply Update
//
//	Given a new download of UT1 that no Update has built, and saved downloads of its categories that are whole, or of which one is gone or
//	holds no entry the parser takes
//	When a manual Update with force parse runs
//	Then it parses the saved download of ads, makes one that is gone, and reports one that fails; the apply Update builds the new download
func TestAReloadLeavesANewDownloadToTheApplyUpdate(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		given func(t *testing.T, fx *loopFixture)
		scope string
		fails bool
	}{
		"both saved downloads": {func(*testing.T, *loopFixture) {}, "both", false},
		"one of them is gone":  {func(t *testing.T, fx *loopFixture) { lose(t, fx.file("dnsbl", "UT1_porn_x.orig")) }, "dnsbl", false},
		"one that cannot be parsed": {func(t *testing.T, fx *loopFixture) {
			touch(t, fx.file("dnsbl", "UT1_ads.orig"), "This list has been discontinued\n")
		}, "both", true},
	} {
		t.Run(name, func(t *testing.T) {
			fx := newLoopFixture(t)
			unbuiltCategories(t, fx)
			tc.given(t, fx)
			if _, err := fx.run(t, Request{Trigger: "manual", Scope: tc.scope, Force: "parse"}); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(fx.file("dnsbl", "UT1_porn_x.orig")); err != nil || adsBuilt(t, fx) {
				t.Errorf("after the Reload: the saved download of porn-x %v, the new one of ads built %t; want it there, and ads parsed from its saved one",
					err, adsBuilt(t, fx))
			}
			failures, err := fx.failures()
			if failed := slices.ContainsFunc(failures, func(f Failure) bool { return f.Feed == "UT1_ads" }); err != nil || failed != tc.fails {
				t.Errorf("after the Reload: failures %+v, %v; want UT1_ads among them: %t", failures, err, tc.fails)
			}
			if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
				t.Fatal(err)
			}
			if open, err := fx.failures(); err != nil || len(open) != 0 || !adsBuilt(t, fx) {
				t.Errorf("after the apply Update: failures %+v, %v, new download built %t; want none, and it built", open, err, adsBuilt(t, fx))
			}
		})
	}
}

// Scenario: a Force Update that downloads the categories builds a new download
//
//	Given a new download of UT1 that no Update has built
//	When a manual Update of both scopes runs with force download, or with force parse once no saved download is left
//	Then it builds the new download
func TestAForceThatReadsTheNewDownloadBuildsIt(t *testing.T) {
	t.Parallel()
	for _, force := range []string{"download", "both", "parse"} {
		t.Run(force, func(t *testing.T) {
			fx := newLoopFixture(t)
			unbuiltCategories(t, fx)
			if force == "parse" {
				lose(t, fx.file("dnsbl", "UT1_ads.orig"), fx.file("dnsbl", "UT1_porn_x.orig"))
			}
			if _, err := fx.run(t, Request{Trigger: "manual", Scope: "both", Force: force}); err != nil {
				t.Fatal(err)
			}
			if !adsBuilt(t, fx) {
				t.Error("after the Update: the new download is not built")
			}
		})
	}
}

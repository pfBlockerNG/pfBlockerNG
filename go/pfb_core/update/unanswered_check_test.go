package update

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// Scenario Outline: a scheduled Update whose feed's source did not answer in this Update records no check (issue #5886)
//
//	Given the feed A with its list and its saved download
//	When a scheduled Update checks A, and the download fails
//	Then no check of A is reported; an occurrence completed before is completed all the same, as "retry-cap-reached", which has no time
func TestAScheduledUpdateWithoutAnAnswerRecordsNoCheck(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		remove  []string // the suffixes of A's files to remove
		text    string   // the source's new content
		gone    bool     // the source is gone
		outcome string
		checked []string
	}{
		"the source is unchanged":                     {outcome: "success", checked: []string{"ipv4:A_v4"}},
		"a changed file that the download refuses":    {text: "\x1f\x8bno archive\n", outcome: "retry-cap-reached"},
		"no saved download, and the download fails":   {remove: []string{".orig"}, gone: true, outcome: "retry-cap-reached"},
		"no saved download, and the download is made": {remove: []string{".orig"}, outcome: "success", checked: []string{"ipv4:A_v4"}},
	} {
		t.Run(name, func(t *testing.T) {
			fx := newLoopFixture(t)
			if _, err := fx.run(t, manual()); err != nil {
				t.Fatal(err)
			}
			source := filepath.Join(fx.src, "A.txt")
			file := func(suffix string) string { return fx.file("original", "A_v4"+suffix) }
			for _, suffix := range tc.remove {
				if err := os.Remove(file(suffix)); err != nil {
					t.Fatal(err)
				}
			}
			if tc.text != "" {
				touch(t, source, tc.text)
			}
			if tc.gone {
				if err := os.Remove(source); err != nil {
					t.Fatal(err)
				}
			}
			res, err := fx.run(t, Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}})
			if err != nil {
				t.Fatal(err)
			}
			if got := res.Outcomes["ipv4:A_v4"]; got != tc.outcome || !slices.Equal(res.Checked, tc.checked) {
				t.Errorf("expected the outcome %q and %q checked, actual %q and %q", tc.outcome, tc.checked, got, res.Checked)
			}
		})
	}
}

// Scenario: a selected provider whose feed names no file is not downloaded, and gives no row
//
//	When extra:bl runs, due or not, THEN it is no check; due, its occurrence is completed without one
func TestABlacklistProviderThatWasNotDownloadedIsNoCheck(t *testing.T) {
	t.Parallel()
	for _, due := range [][]string{nil, {"extra:bl"}} {
		x := extrasBox(t)
		if err := os.RemoveAll(x.DBDir); err != nil {
			t.Fatal(err)
		}
		x.Settings.MaxMindAccount = ""
		x.RunVerb = func(_ context.Context, v feedfetch.ExtrasVerb) (int, feedfetch.ExtrasResult) {
			if v.Name != "bl" {
				return 0, feedfetch.ExtrasResult{OK: true}
			}
			return 0, feedfetch.ExtrasResult{OK: true, Rows: []feedfetch.ExtrasRow{{Kind: "blacklist", Provider: "ut1", Result: feedfetch.Result{OK: true}}}}
		}
		out := x.Stage(t.Context(), due)
		if slices.Contains(out.Succeeded, "extra:bl") || slices.Contains(out.Attempted, "extra:bl") || !slices.Equal(out.Unchecked, due) {
			t.Errorf("due %q: expected no check, actual %+v", due, out)
		}
	}
}

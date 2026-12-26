package update

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Issue #6095: a feed whose setting changed has one result in an Update, whether its download or its saved copy made its list.

// GIVEN a feed that was published from a web page, and a script that is required now, so that the page can be read no more
// WHEN a setting changes, and a forced download gets a list THEN nothing is open;
// WHEN the download fails instead THEN that is the one open failure.
func TestAFeedWhoseSettingChangedHasOneFailureAtMost(t *testing.T) {
	const refused = "feed/ipv4:A_v4 parse converter_script_needed 1000"
	for name, tc := range map[string]struct {
		source string
		open   []string
	}{
		"a list":         {"93.184.220.0/22\n", []string{}},
		"no answer":      {"", []string{openA}},
		"a page as well": {"<html>\n<body>\n93.184.219.1\n</body>\n</html>\n", []string{refused}},
	} {
		t.Run(name, func(t *testing.T) {
			fx := newLoopFixture(t)
			file := filepath.Join(fx.src, "A.txt")
			touch(t, file, "<html>\n<body>\n93.184.218.1\n</body>\n</html>\n")
			fx.settings["ingest"]["requireConverterScripts"] = false
			fx.reply(t)
			must(t, fx, manual(), 500, false)
			fx.settings["ingest"]["requireConverterScripts"] = true
			groupOf(fx, "feeds/ipv4")["suppressionCidr"] = 24
			fx.reply(t)
			if touch(t, file, tc.source); tc.source == "" {
				lose(t, file)
			}
			must(t, fx, Request{Trigger: "manual", Scope: "both", Force: "download"}, 1000, false)
			wantOpen(t, fx, "after the download", tc.open...)
		})
	}
}

// GIVEN a feed whose saved copy a Reload could not read
// WHEN its download fails, and a changed setting has the copy parsed again THEN the failure of the copy closes and that of the download is open.
func TestTheCopyThatAChangedSettingReadsClosesItsFailure(t *testing.T) {
	fx := newLoopFixture(t)
	file := filepath.Join(fx.src, "A.txt")
	touch(t, file, "<html>\n<body>\n93.184.218.1\n</body>\n</html>\n")
	require := func(on bool) {
		fx.settings["ingest"]["requireConverterScripts"] = on
		fx.reply(t)
	}
	require(false)
	must(t, fx, manual(), 500, false)
	require(true)
	must(t, fx, reload(), 600, false)
	wantOpen(t, fx, "after the Reload", "feed/ipv4:A_v4 parse converter_script_needed 600")
	groupOf(fx, "feeds/ipv4")["suppressionCidr"] = 24
	require(false)
	lose(t, file)
	must(t, fx, Request{Trigger: "manual", Scope: "both", Force: "download"}, 1000, false)
	wantOpen(t, fx, "after the failed download", "feed/ipv4:A_v4 download feed_fetch_failed 600") // the feed fails since the Reload
}

// GIVEN a new download of a Blacklist provider, and a changed setting that the parse of its categories reads
// WHEN an Update builds them THEN the provider's marker is consumed;
// WHEN a category is not in the new download THEN the marker stays.
func TestAChangedSettingLeavesNoMarkerOfABuiltCategory(t *testing.T) {
	for name, req := range map[string]Request{"an apply": {Trigger: "apply"}, "a retry": {Trigger: "retry"}, "a manual Update": manual(),
		"a forced download": {Trigger: "manual", Scope: "both", Force: "download"}} {
		for _, gone := range []bool{false, true} {
			t.Run(name+map[bool]string{true: ", a category is gone"}[gone], func(t *testing.T) {
				fx := newLoopFixture(t)
				marker := unbuiltCategories(t, fx)
				fx.settings["ingest"]["dnsblIp"] = false
				fx.replyPending(t, true)
				if gone {
					lose(t, filepath.Join(fx.db, "UT1", "UT1_ads"))
				}
				must(t, fx, req, 1000, false)
				if _, err := os.Stat(marker); (err == nil) != gone {
					t.Errorf("the marker: %v, want it there: %v", err, gone)
				}
			})
		}
	}
}

// GIVEN a feed whose saved copy a Reload could not read, and a changed setting
// WHEN the next download holds no address, so that the copy and the last list stay
// THEN the failure of the copy stays open, and the source counts as checked and not as failed.
func TestAnEmptyDownloadLeavesTheFailureOfTheCopyOpen(t *testing.T) {
	const refused = "feed/ipv4:A_v4 parse converter_script_needed 600"
	fx := newLoopFixture(t)
	file, list := filepath.Join(fx.src, "A.txt"), filepath.Join(fx.db, "original", "A_v4.parsed.ip")
	touch(t, file, "<html>\n<body>\n93.184.216.0/22\n</body>\n</html>\n")
	fx.settings["ingest"]["requireConverterScripts"] = false
	fx.reply(t)
	must(t, fx, manual(), 500, false)
	made := readOr(t, list)
	fx.settings["ingest"]["requireConverterScripts"] = true
	fx.reply(t)
	must(t, fx, reload(), 600, false)
	wantOpen(t, fx, "after the Reload", refused)
	groupOf(fx, "feeds/ipv4")["suppressionCidr"] = 24
	fx.reply(t)
	touch(t, file, "0.0.0.0\n")
	result, err := fx.run(t, Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}})
	if err != nil {
		t.Fatal(err)
	}
	wantOpen(t, fx, "after the empty download", refused)
	if n := readUpdaterState(fx.state).Failures["A_v4"]; !slices.Contains(result.Checked, "ipv4:A_v4") || n != 0 || readOr(t, list) != made {
		t.Errorf("checked %q, %d failed downloads, the list %q; want the feed checked, none and %q", result.Checked, n, readOr(t, list), made)
	}
}

// WHEN a download fails, or gives a web page, and a changed setting has the saved copy parsed again THEN the failure says so, and not that the
// last list stays; WHEN no setting changed THEN it says that.
func TestAFailureSaysWhatBecameOfTheList(t *testing.T) {
	for name, page := range map[string]string{"no answer": "", "a web page": "<html>\n<body>\n93.184.219.1\n</body>\n</html>\n"} {
		for _, changed := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, a changed setting %v", name, changed), func(t *testing.T) {
				fx := newLoopFixture(t)
				file := filepath.Join(fx.src, "A.txt")
				touch(t, file, "93.184.216.0/22\n")
				fx.settings["ingest"]["requireConverterScripts"] = true
				fx.reply(t)
				must(t, fx, manual(), 500, false)
				if changed {
					groupOf(fx, "feeds/ipv4")["suppressionCidr"] = 24
				}
				fx.reply(t)
				if touch(t, file, page); page == "" {
					lose(t, file)
				}
				must(t, fx, Request{Trigger: "manual", Scope: "both", Force: "download"}, 1000, false)
				open, _ := ReadFailures(fx.state)
				if len(open) != 1 {
					t.Fatalf("the open failures are %+v, want one", open)
				}
				text := strings.ToLower(open[0].Message)
				if again, stays := strings.Contains(text, "saved download was processed again"), strings.Contains(text, "last list"); again != changed || stays == changed {
					t.Errorf("the failure says %q", open[0].Message)
				}
			})
		}
	}
}

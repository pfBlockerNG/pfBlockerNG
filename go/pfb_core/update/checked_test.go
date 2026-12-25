package update

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedstage"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/worklist"
)

// Feature: what an Update reports as checked (issue #5886)
//
// Scenario: each kind of Update of the feeds A, B and D, one after the other
//
//	Given a group that also has a Custom List, which is no item of the schedule
//	When an Update downloads a feed, or asks its source and finds it unchanged, whatever its trigger
//	Then it reports the feed as checked, and not one whose download failed or whose source it did not ask
func TestAnUpdateReportsTheFeedsWhoseSourceAnswered(t *testing.T) {
	fx := newLoopFixture(t)
	fx.group("ipv4")["customList"] = "93.184.218.1\n"
	fx.reply(t)
	all := []string{"dnsbl:D", "ipv4:A_v4", "ipv4:B_v4"}
	run := func(what string, req Request, want ...string) {
		t.Helper()
		res, err := fx.run(t, req)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		slices.Sort(res.Checked)
		if !slices.Equal(res.Checked, want) {
			t.Errorf("%s: expected %q checked, actual %q", what, want, res.Checked)
		}
	}
	forced := func(force string) Request { return Request{Trigger: "manual", Scope: "both", Force: force} }

	run("the first Update", forced("none"), all...)
	run("a plain Update that uses the saved downloads", forced("none"))
	run("a Reload", forced("parse"))
	run("a forced download of unchanged files", forced("download"), all...)
	run("an apply with nothing to download", Request{Trigger: "apply"})
	run("a scheduled check that finds A unchanged", Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}}, "ipv4:A_v4")
	touch(t, filepath.Join(fx.src, "A.txt"), "93.184.216.9\n")
	run("a scheduled check that finds A changed", Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}}, "ipv4:A_v4")
	if err := os.Remove(filepath.Join(fx.src, "B.txt")); err != nil {
		t.Fatal(err)
	}
	run("a forced download that fails for B", forced("download"), "dnsbl:D", "ipv4:A_v4")
}

// WHEN the apply of an Update defers THEN the worker's receipt keeps what the Update checked, and nothing else it reported.
func TestADeferredReceiptKeepsTheChecksAlone(t *testing.T) {
	code := deferredStatus
	finished := int64(2)
	kept := workerState{FinishedAt: &finished, ExitCode: &code, Result: Result{Checked: []string{"extra:dcc"}}}
	if res, err := kept.outcome(); err != ErrDeferred || !slices.Equal(res.Checked, []string{"extra:dcc"}) || res.Outcomes != nil {
		t.Errorf("expected the check of extra:dcc and ErrDeferred, actual %+v, %v", res, err)
	}
}

// WHEN the source of a Custom List or of a Blacklist category answers THEN no check is reported: neither is a feed of the schedule.
func TestOnlyAFeedOfTheScheduleIsReportedAsChecked(t *testing.T) {
	for id, want := range map[string]bool{"ipv4:A_v4": true, "custom:ipv4:Alpha": false, "blacklist:p:c": false} {
		item := worklist.Item{Feed: feedstage.Feed{ID: id, Custom: id == "custom:ipv4:Alpha"}}
		if got := checkedSource(item, feedstage.Result{Answered: true}); got != want {
			t.Errorf("%s: expected %v, actual %v", id, want, got)
		}
	}
}

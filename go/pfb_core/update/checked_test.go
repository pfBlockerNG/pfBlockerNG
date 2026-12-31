package update

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedplan"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedrun"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
)

// Feature: what an Update reports as checked (issue #5886)
//
// Scenario: each kind of Update of the feeds A, B and D, one after the other
//
//	Given a group that also has a Custom Source, which is no item of the schedule
//	When an Update downloads a feed, or asks its source and finds it unchanged, whatever its trigger
//	Then it reports the feed as checked, as a forced one does a Custom Source, and not one whose download failed or whose source it did not ask
func TestAnUpdateReportsTheFeedsWhoseSourceAnswered(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	fx.group("ipv4")["customList"] = "93.184.218.1\n"
	fx.reply(t)
	all := []string{"dnsbl:D", "ipv4:A_v4", "ipv4:B_v4"}
	withText := append([]string{"custom:ipv4:Abuse"}, all...)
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
	run("a forced download of unchanged files", forced("download"), withText...)
	run("an apply with nothing to download", Request{Trigger: "apply"})
	run("a scheduled check that finds A unchanged", Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}}, "ipv4:A_v4")
	touch(t, filepath.Join(fx.src, "A.txt"), "93.184.216.9\n")
	run("a scheduled check that finds A changed", Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}}, "ipv4:A_v4")
	touch(t, filepath.Join(fx.src, "A.txt"), "no address\n")
	run("a forced download of a file for A that its parse refuses", forced("download"), withText...)
	if open := openAt(t, fx); len(open) != 1 || !strings.Contains(open[0], "no_usable_entry") {
		t.Errorf("expected the parse of A to fail alone, actual %q", open)
	}
	if err := os.Remove(filepath.Join(fx.src, "B.txt")); err != nil {
		t.Fatal(err)
	}
	run("a forced download that fails for B", forced("download"), "custom:ipv4:Abuse", "dnsbl:D", "ipv4:A_v4")
}

// WHEN a scheduled Update names a feed on Hold that has its list THEN the occurrence is a success, though no source was asked.
func TestAHeldFeedThatIsDueSucceedsWithoutACheck(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	fx.reply(t)
	if _, err := fx.run(t, Request{Trigger: "manual", Scope: "both"}); err != nil {
		t.Fatal(err)
	}
	for _, row := range rows(groupOf(fx, "feeds/ipv4")["feeds"]) {
		row["state"] = "hold"
	}
	fx.reply(t)
	res, err := fx.run(t, Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcomes["ipv4:A_v4"] != feedplan.Done || len(res.Checked) != 0 {
		t.Errorf("expected success and no check, actual %q, checked %q", res.Outcomes, res.Checked)
	}
}

// WHEN a scheduled check finds a feed changed on its server, and the feed is built from the answer of that check
// THEN the feed is reported as checked, and its server was asked once.
func TestAChangeFoundByItsCheckIsReportedAsChecked(t *testing.T) {
	t.Parallel()
	c := e2eCaseNamed(t, "both_first_run_then_unchanged_then_changed")
	const first, changed = 0, 2
	c.Steps[changed].Request = Request{Trigger: "scheduled", Feeds: []string{"ipv4:E2E1A_v4"}}
	c.Expect[changed].Snapshot = bytes.Replace(c.Expect[changed].Snapshot, []byte(`"scheduledWorkDisabled": true`), []byte(`"scheduledWorkDisabled": false`), 1)
	sb := newE2ESandbox(t, c, "127.0.0.2")
	if err := sb.run(t, c, first); err != nil {
		t.Fatalf("the first Update: %v\n%s", err, logText(t, sb.log))
	}
	before := len(sb.auth)
	sb.prepare(t, c, changed)
	res, err := runCmd(t, &Command{Path: sb.self, Loop: sb.loop}, c.Steps[changed].Request, sb.log)
	if err != nil {
		t.Fatalf("the scheduled Update: %v\n%s", err, logText(t, sb.log))
	}
	if n := len(sb.auth) - before; !slices.Equal(res.Checked, []string{"ipv4:E2E1A_v4"}) || n != 1 {
		t.Errorf("expected ipv4:E2E1A_v4 checked with one request, actual %q with %d", res.Checked, n)
	}
}

// WHEN the apply of an Update defers THEN the worker's receipt keeps what the Update checked, and nothing else it reported.
func TestADeferredReceiptKeepsTheChecksAlone(t *testing.T) {
	t.Parallel()
	code := deferredStatus
	finished := int64(2)
	kept := workerState{FinishedAt: &finished, ExitCode: &code, Result: Result{Checked: []string{"extra:dcc"},
		Outcomes: map[string]string{"ipv4:A_v4": "success"}, Attempted: []string{"extra:bl"}, GeoIPReady: new(true)}}
	if res, err := kept.outcome(); err != ErrDeferred || !slices.Equal(res.Checked, []string{"extra:dcc"}) ||
		res.Outcomes != nil || res.Attempted != nil || res.GeoIPReady != nil {
		t.Errorf("expected the check of extra:dcc and ErrDeferred, actual %+v, %v", res, err)
	}
}

// WHEN a worker that reported a check alone died before publishing completion THEN recovery records the check.
func TestASalvagedCheckIsRecorded(t *testing.T) {
	t.Parallel()
	log := independentLog(t)
	touch(t, log.Name()+".status", validWorkerJSON(t))
	touch(t, log.Name()+".result", `{"version":1,"outcomes":{},"checked":["extra:dcc"]}`+"\n")
	var recorded []Result
	if err := Recover(log.Name(), func(_ int64, _ map[string]int64, res Result, _ error) error {
		recorded = append(recorded, res)
		return nil
	}); err != nil || len(recorded) != 1 || !slices.Equal(recorded[0].Checked, []string{"extra:dcc"}) {
		t.Errorf("expected the check recorded once, actual %+v, %v", recorded, err)
	}
}

// WHEN a run answers THEN the check of a download and of a Custom Source is reported, and none of what is made of data that Core has.
func TestOnlyWhatIsDueByItselfIsReportedAsChecked(t *testing.T) {
	t.Parallel()
	for origin, want := range map[feedset.Origin]bool{feedset.Download: true, feedset.Typed: true, feedset.Category: false, feedset.Country: false, feedset.ASN: false} {
		line := Result{Outcomes: map[string]string{}}
		(&updater{}).ranList(feedplan.Item{List: &feedset.List{Kind: "ipv4", Stem: "a", Origin: origin}}, feedrun.Result{Answered: true}, &line)
		if got := len(line.Checked) == 1; got != want {
			t.Errorf("%s: expected %v, actual %v", origin, want, got)
		}
	}
}

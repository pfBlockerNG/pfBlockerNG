package update

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// recordOf is the record in dir, which must be readable.
func recordOf(t *testing.T, dir string) Record {
	t.Helper()
	rec, err := ReadRecord(dir)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

// timedRun runs req as an Update the gate started at start and that ends at end.
func timedRun(t *testing.T, fx *loopFixture, req Request, start, end int64) error {
	t.Helper()
	prev := loopNow
	defer func() { loopNow = prev }()
	loopNow = func() time.Time { return time.Unix(end, 0) }
	u := fx.updater(t, req)
	defer u.lock.Close()
	u.started = start
	err := u.run()
	os.Remove(fx.log.Name() + ".result")
	return err
}

// GIVEN Updates that succeed, fail at their apply, find nothing due, run an apply only or are skipped
// THEN the record holds the start and the end of the last one that did feed work: pfSense times no pass of a settings save,
// and a skipped Update did nothing.
func TestTheRecordHoldsTheTimesOfTheLastUpdateWithFeedWork(t *testing.T) {
	fx := newLoopFixture(t)
	if got := recordOf(t, fx.state); got.LastStart != 0 || got.LastEnd != 0 {
		t.Fatalf("before any Update: %+v, want no times", got)
	}
	for _, step := range []struct {
		name               string
		req                Request
		start, end         int64
		wantStart, wantEnd int64
		exit               string
		off                bool
	}{
		{name: "a manual Update", req: manual(), start: 1000, end: 1010, wantStart: 1000, wantEnd: 1010},
		{name: "an apply of a settings save", req: Request{Trigger: "apply"}, start: 1100, end: 1110, wantStart: 1000, wantEnd: 1010},
		{name: "a scheduled Update with nothing due", req: Request{Trigger: "scheduled"}, start: 1200, end: 1210, wantStart: 1200, wantEnd: 1210},
		{name: "an Update whose apply fails", req: manual(), start: 1300, end: 1310, wantStart: 1300, wantEnd: 1310, exit: "1"},
		{name: "a clock set back while it ran", req: manual(), start: 1400, end: 1350, wantStart: 1400, wantEnd: 1400},
		{name: "a skipped Update", req: manual(), start: 1500, end: 1510, wantStart: 1400, wantEnd: 1400, off: true},
	} {
		os.Remove(filepath.Join(fx.applyDir, "exit"))
		if step.exit != "" {
			touch(t, filepath.Join(fx.applyDir, "exit"), step.exit)
		}
		fx.settings["ingest"]["packageDisabled"] = step.off
		fx.reply(t)
		if err := timedRun(t, fx, step.req, step.start, step.end); (err != nil) != (step.exit != "" || step.off) {
			t.Fatalf("%s: run = %v", step.name, err)
		}
		if got := recordOf(t, fx.state); got.LastStart != step.wantStart || got.LastEnd != step.wantEnd {
			t.Errorf("after %s: start %d, end %d; want %d and %d", step.name, got.LastStart, got.LastEnd, step.wantStart, step.wantEnd)
		}
	}
}

// GIVEN an earlier Update that ended
// WHILE the next one runs THEN the record has its start and still the end of the earlier one.
func TestTheEndStaysThePreviousOneWhileAnUpdateRuns(t *testing.T) {
	fx := newLoopFixture(t)
	if err := timedRun(t, fx, manual(), 1000, 1010); err != nil {
		t.Fatal(err)
	}
	prev := boundary
	t.Cleanup(func() { boundary = prev })
	seen := map[string]Record{}
	boundary = func(name string) { seen[name], _ = ReadRecord(fx.state) }
	if err := timedRun(t, fx, manual(), 2000, 2010); err != nil {
		t.Fatal(err)
	}
	for _, at := range []string{"extras", "publish-ip", "end"} {
		if got := seen[at]; got.LastStart != 2000 || got.LastEnd != 1010 {
			t.Errorf("at %s: start %d, end %d; want 2000 and the previous end 1010", at, got.LastStart, got.LastEnd)
		}
	}
}

// GIVEN a worker killed in the middle of an Update
// THEN its start stays later than the previous end, also once a new Core recovered the Update: it was cut short.
func TestAKilledUpdateLeavesItsStartLaterThanTheEnd(t *testing.T) {
	c := e2eCaseNamed(t, "both_first_run_then_unchanged_then_changed")
	sb := newE2ESandbox(t, c, "")
	dir := filepath.Dir(sb.log.Name())
	touch(t, filepath.Join(dir, updaterStateName), `{"pendingFeeds":[],"lastStart":100,"lastEnd":200}`)
	touch(t, filepath.Join(dir, "kill"), "publish-ip")
	if err := sb.run(t, c, 0); err == nil {
		t.Fatal("the worker was not killed")
	}
	if err := Recover(sb.log.Name(), func(int64, map[string]int64, Result, error) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if got := recordOf(t, dir); got.LastEnd != 200 || got.LastStart <= 200 {
		t.Errorf("after the kill: start %d, end %d; want a later start and the end 200", got.LastStart, got.LastEnd)
	}
}

// GIVEN a feed that cannot be downloaded and a set the apply could not load
// THEN the record holds both open with the labels pfSense's ledger gives them, until an apply that meets neither; an Update outside the
// window and one the apply deferred leave them open.
func TestTheRecordHoldsTheFailuresTheLastApplyLeftOpen(t *testing.T) {
	fx := newLoopFixture(t)
	noon := time.Date(2026, 1, 1, 12, 0, 0, 0, time.Local).Unix() // the window is read in the local zone
	for _, name := range []string{"A.txt", "D.txt"} {
		if err := os.Remove(filepath.Join(fx.src, name)); err != nil {
			t.Fatal(err)
		}
	}
	failApply(t, fx, `{"version":2,"failed":[{"id":"ip-set/Abuse/ipv4","stage":"apply","message":"not replaced"}]}`, "1")
	if err := timedRun(t, fx, manual(), noon+100, noon+110); err == nil {
		t.Fatal("run = nil, want the apply's failure")
	}
	want := []OpenFailure{{"dnsbl", "feed/dnsbl:D", "download"}, {"ip", "ip-set/Abuse/ipv4", "download"}, {"ip", "pfB_Abuse_v4", "apply"}}
	stands := func(when string) {
		t.Helper()
		if got := recordOf(t, fx.state).Open; !slices.Equal(got, want) {
			t.Fatalf("%s: open %v, want %v", when, got, want)
		}
	}
	stands("after the failures")

	succeedApply(t, fx)
	fx.settings["ingest"]["applyWindow"] = "05:00-06:00"
	fx.reply(t)
	outside := Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}}
	if err := timedRun(t, fx, outside, noon+200, noon+210); err != nil || fx.request(t)["pendingOutsideWindow"] != true {
		t.Fatalf("run = %v, request %v; want the pending work recorded only", err, fx.request(t))
	}
	stands("after an Update outside the window")
	delete(fx.settings["ingest"], "applyWindow")
	fx.reply(t)
	touch(t, filepath.Join(fx.applyDir, "exit"), "75")
	if err := timedRun(t, fx, manual(), noon+300, noon+310); err == nil {
		t.Fatal("run = nil, want the Update deferred")
	}
	stands("after a deferred apply")

	succeedApply(t, fx)
	touch(t, filepath.Join(fx.src, "A.txt"), "93.184.216.1\n")
	touch(t, filepath.Join(fx.src, "D.txt"), "ads.example\n")
	if err := timedRun(t, fx, manual(), noon+400, noon+410); err != nil {
		t.Fatal(err)
	}
	if got := recordOf(t, fx.state).Open; len(got) != 0 {
		t.Errorf("after an Update without a failure: %v still open", got)
	}
}

// GIVEN open failures of IP feeds and sets, of DNSBL feeds and of DNSBLIP's sets, which both scopes apply
// WHEN a manual Update of one scope applies without a failure THEN it closes those its apply covers and no other.
func TestAnUpdateOfOneScopeKeepsTheFailuresOfTheOther(t *testing.T) {
	ip := []OpenFailure{{"ip", "geoip", "parse"}, {"ip", "ip-set/Abuse/ipv4", "download"}, {"ip", "pfB_Abuse_v4", "apply"},
		{"ip", "pfB_DNSBLIP_vip_v4", "apply"}} // the last one is a group's of the user
	dnsbl := []OpenFailure{openFailure("feed/custom:dnsbl:Ads", "parse"), {"dnsbl", "feed/dnsbl:D", "download"}}
	dnsblip := []OpenFailure{{"ip", "ip-set/DNSBLIP/ipv4", "core"}, {"ip", "pfB_DNSBLIP_v6", "apply"}}
	for scope, want := range map[string][]OpenFailure{"ip": dnsbl, "dnsbl": ip, "both": nil} {
		t.Run(scope, func(t *testing.T) {
			fx := newLoopFixture(t)
			b, err := json.Marshal(updaterState{Record: Record{Open: slices.Concat(ip, dnsbl, dnsblip)}})
			if err != nil {
				t.Fatal(err)
			}
			touch(t, filepath.Join(fx.state, updaterStateName), string(b))
			if err := timedRun(t, fx, Request{Trigger: "manual", Scope: scope}, 1000, 1010); err != nil {
				t.Fatal(err)
			}
			if got := recordOf(t, fx.state).Open; !slices.Equal(got, want) {
				t.Errorf("open %v, want %v", got, want)
			}
		})
	}
}

// GIVEN a set the last apply could not load
// WHEN the next apply runs but its result is not whole THEN the set stays open, beside what that Update and the part of the result
// that can be read name, each once. A whole result replaces them all.
func TestAnApplyWithoutAWholeResultClosesNoFailure(t *testing.T) {
	const failed = `{"version":2,"failed":[{"id":"ip-set/Abuse/ipv4","stage":"%s","message":"not replaced"}]}`
	set, feed := OpenFailure{"ip", "pfB_Abuse_v4", "apply"}, OpenFailure{"dnsbl", "feed/dnsbl:D", "download"}
	for _, tc := range []struct {
		name, apply string
		want        []OpenFailure
	}{
		{"an empty result", "exit 1", []OpenFailure{feed, set}},
		{"a result cut in its first line", `printf '{"version":2,"fai' >&3; exit 1`, []OpenFailure{feed, set}},
		{"a result cut after a line", "printf '" + fmt.Sprintf(failed, "fetch") + `\n{"version":2,"fai' >&3; exit 1`,
			[]OpenFailure{feed, set, {"ip", "pfB_Abuse_v4", "fetch"}}},
		{"the same set in a cut result", "printf '" + fmt.Sprintf(failed, "apply") + `\n{"version":2,"fai' >&3; exit 1`, []OpenFailure{feed, set}},
		{"a result that cannot be read", "echo '{bad}' >&3; exit 0", []OpenFailure{feed, set}},
		{"an apply killed by a signal", "kill -KILL $$", []OpenFailure{feed, set}},
		{"a whole result", "printf '" + fmt.Sprintf(failed, "fetch") + `\n' >&3; exit 1`, []OpenFailure{feed, {"ip", "pfB_Abuse_v4", "fetch"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newLoopFixture(t)
			touch(t, filepath.Join(fx.state, updaterStateName), `{"pendingFeeds":[],"openFailures":[{"facility":"ip","item":"pfB_Abuse_v4","stage":"apply"}]}`)
			if err := os.Remove(filepath.Join(fx.src, "D.txt")); err != nil {
				t.Fatal(err)
			}
			script(t, filepath.Join(fx.applyDir, "apply.sh"), "cat > /dev/null; "+tc.apply)
			if err := timedRun(t, fx, manual(), 2000, 2010); err == nil {
				t.Fatal("run = nil, want the apply's failure")
			}
			if got := recordOf(t, fx.state).Open; !slices.Equal(got, tc.want) {
				t.Errorf("open %v, want %v", got, tc.want)
			}
		})
	}
}

// GIVEN a feed whose failed download is open
// WHEN it answers again with the content it had before, so that no set changes THEN the next check of it closes its entry.
func TestAFeedThatRecoversUnchangedClosesItsEntry(t *testing.T) {
	fx := newLoopFixture(t)
	if err := timedRun(t, fx, manual(), 1000, 1010); err != nil {
		t.Fatal(err)
	}
	feed := filepath.Join(fx.src, "A.txt")
	content, err := os.ReadFile(feed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(feed); err != nil {
		t.Fatal(err)
	}
	check := Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}}
	if err := timedRun(t, fx, check, 2000, 2010); err != nil {
		t.Fatal(err)
	}
	if got := recordOf(t, fx.state).Open; !slices.Contains(got, OpenFailure{"ip", "ip-set/Abuse/ipv4", "download"}) {
		t.Fatalf("after the failed download: open %v", got)
	}
	touch(t, feed, string(content))
	if err := timedRun(t, fx, check, 3000, 3010); err != nil {
		t.Fatal(err)
	}
	if got := recordOf(t, fx.state).Open; len(got) != 0 {
		t.Errorf("after the feed answered again: %v still open", got)
	}
}

// GIVEN a state that cannot be read
// WHEN an Update fails before a stage writes the state THEN the file is as it was: the times alone never replace it. Once a stage
// replaced it, the times are recorded.
func TestTheTimesAloneNeverReplaceADamagedState(t *testing.T) {
	const damaged = `{"pendingFeeds":["ipv4:A_v4"],"applyOwed":tru`
	fx := newLoopFixture(t)
	state := filepath.Join(fx.state, updaterStateName)
	touch(t, state, damaged)
	logs := fx.logs
	fx.logs = filepath.Join(fx.state, "missing") // the work list fails at its logs
	if err := timedRun(t, fx, manual(), 1000, 1010); err == nil {
		t.Fatal("run = nil, want the work list's failure")
	}
	if b, err := os.ReadFile(state); err != nil || string(b) != damaged {
		t.Errorf("the state is %q (%v), want it as it was", b, err)
	}
	fx.logs = logs
	if err := timedRun(t, fx, manual(), 2000, 2010); err != nil {
		t.Fatal(err)
	}
	if got := recordOf(t, fx.state); got.LastStart != 2000 || got.LastEnd != 2010 {
		t.Errorf("after an Update that wrote the state: start %d, end %d; want 2000 and 2010", got.LastStart, got.LastEnd)
	}
}

// GIVEN failed downloads counted on an earlier day
// WHEN the state goes missing after the start was recorded THEN the Update does not count them as today's.
func TestTheStartKeepsNoCountsOfAnEarlierDay(t *testing.T) {
	fx := newLoopFixture(t)
	state := filepath.Join(fx.state, updaterStateName)
	touch(t, state, `{"pendingFeeds":[],"failuresDay":"1969-01-01","failures":{"A_v4":3}}`)
	prev := boundary
	t.Cleanup(func() { boundary = prev })
	boundary = func(name string) {
		if name == "change-detection" {
			os.Remove(state)
		}
	}
	if err := timedRun(t, fx, manual(), 1_000_000, 1_000_010); err != nil {
		t.Fatal(err)
	}
	if st := readUpdaterState(fx.state); len(st.Failures) != 0 || st.FailuresDay == "1969-01-01" {
		t.Errorf("the counts of %s are %v, want none", st.FailuresDay, st.Failures)
	}
}

// The facility and the stage of an issue are those pfb_outpost_issues() files it under, but for a DNSBL group's custom list, which it
// files under ip.
func TestAnIssuesLabelsAreThoseOfPfSensesLedger(t *testing.T) {
	t.Parallel()
	for resource, want := range map[string]string{"dnsbl/snapshot": "dnsbl", "feed/dnsbl:Ads": "dnsbl", "feed/blacklist:ut1:ads": "dnsbl",
		"feed/custom:dnsbl:Ads": "dnsbl", "feed/ipv4:A_v4": "ip", "ip-set/Abuse/ipv4": "ip", "geoip": "ip"} {
		if got := openFailure(resource, "apply"); got != (OpenFailure{want, resource, "core"}) {
			t.Errorf("%s at apply: %+v, want facility %s and stage core", resource, got, want)
		}
		if got := openFailure(resource, "parse").Stage; got != "parse" {
			t.Errorf("%s at parse: stage %q", resource, got)
		}
	}
}

// A state that does not exist is no Update yet; one that cannot be read is an error, and the read leaves it as it is.
func TestReadRecordNeitherRepairsNorCreates(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if got, err := ReadRecord(dir); err != nil || got.LastStart != 0 || got.Open != nil {
		t.Errorf("without a state: %+v, %v; want an empty record", got, err)
	}
	if files, _ := os.ReadDir(dir); len(files) != 0 {
		t.Errorf("the read made %v", files)
	}
	for _, text := range []string{"", "{bad", `[]`, `{"lastStart":"soon"}`, `{"openFailures":[1]}`} {
		touch(t, filepath.Join(dir, updaterStateName), text)
		if _, err := ReadRecord(dir); err == nil || !strings.Contains(err.Error(), updaterStateName) {
			t.Errorf("a state of %q: error %v, want one that names the file", text, err)
		}
		if b, _ := os.ReadFile(filepath.Join(dir, updaterStateName)); string(b) != text {
			t.Errorf("the read changed the state %q to %q", text, b)
		}
	}
}

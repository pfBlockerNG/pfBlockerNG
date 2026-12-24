package update

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
)

// Issue #5713: with --settings-file the platform's file carries the token of a change that waits for an apply, and Core records
// the token it applied: the change waits while the two differ.

// fileFixture is a loopFixture whose settings the platform's file holds.
type fileFixture struct {
	*loopFixture
	path string
}

func newFileFixture(t *testing.T) *fileFixture {
	fx := &fileFixture{loopFixture: newLoopFixture(t)}
	fx.path = filepath.Join(fx.root, "settings-file")
	fx.place(t, `null`)
	return fx
}

// place replaces the file with fx.settings and the JSON value token.
func (fx *fileFixture) place(t *testing.T, token string) {
	t.Helper()
	projections := map[string]any{}
	for id, values := range fx.settings {
		projections[id] = map[string]any{"values": values}
	}
	b, err := json.Marshal(map[string]any{"format": 1, "revision": 3, "projections": projections, "pendingToken": json.RawMessage(token)})
	if err != nil {
		t.Fatal(err)
	}
	touch(t, fx.path+".new", string(b))
	if err := os.Rename(fx.path+".new", fx.path); err != nil {
		t.Fatal(err)
	}
}

func (fx *fileFixture) update(t *testing.T, req Request) error {
	t.Helper()
	loop := fx.loop()
	loop.SettingsCmd, loop.SettingsFile = "", fx.path
	_, err := fx.runLoop(t, loop, req)
	return err
}

// waits is whether a Core that starts now holds the change pending: it reads the file and the state directory alone.
func (fx *fileFixture) waits(t *testing.T) bool {
	t.Helper()
	st, err := settings.Load(&settings.PlatformFile{Path: fx.path}, settings.Production())
	if err != nil {
		t.Fatal(err)
	}
	return PendingApply(fx.state, st)
}

// atStage runs f before the stage name of every Update of this test, until the test puts boundary back.
func atStage(t *testing.T, name string, f func()) {
	t.Helper()
	prev := boundary
	t.Cleanup(func() { boundary = prev })
	boundary = func(stage string) {
		prev(stage)
		if stage == name {
			f()
		}
	}
}

// GIVEN a file that switches the package off, and a state file that cannot be written
// WHEN its apply Update runs
// THEN the apply takes the package down all the same.
func TestAPackageIsTakenDownWithoutARecordOfIt(t *testing.T) {
	fx := newFileFixture(t)
	fx.place(t, `"tok-A"`)
	if err := fx.update(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	fx.settings["ingest"]["packageDisabled"] = true
	fx.place(t, `"tok-B"`)
	atStage(t, "work-list", func() { // its lock cannot be opened
		lock := filepath.Join(fx.state, updaterStateName+".lock")
		if err := os.RemoveAll(lock); err != nil {
			t.Error(err)
		}
		mkdirs(t, lock)
	})
	if err := fx.update(t, Request{Trigger: "apply"}); err == nil {
		t.Error("the Update hides that it could not record the token")
	}
	if n := fx.applyRuns(t); n != 2 {
		t.Fatalf("the apply ran %d times, want two: the takedown did not run", n)
	}
	if !fx.waits(t) {
		t.Error("the change no longer waits, though nothing recorded it")
	}
}

// WHEN an Update that settles no token applies the file applied last THEN that file still does not wait.
func TestTheFileAppliedLastWaitsForNoFurtherApply(t *testing.T) {
	fx := newFileFixture(t)
	if fx.place(t, `"tok-A"`); !fx.waits(t) {
		t.Fatal("before any Update the change does not wait")
	}
	for _, req := range []Request{{Trigger: "apply"}, {Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}}, {Trigger: "manual", Scope: "ip", Force: "parse"}} {
		if err := fx.update(t, req); err != nil {
			t.Fatal(err)
		}
		if fx.waits(t) {
			t.Errorf("the file waits again after an Update of trigger %s", req.Trigger)
		}
	}
	if fx.applyRuns(t) != 3 {
		t.Fatalf("the apply ran %d times, want three", fx.applyRuns(t))
	}
}

// GIVEN a file with a new token
// WHEN its apply Update does not succeed, or ends between the apply and the record
// THEN the change still waits, and so does the file before it if it is placed again, since the firewall may hold either; the next
// apply Update that succeeds settles the change. The apply's request names no token.
func TestASettingsFilesTokenWaitsUntilAnApplySucceeds(t *testing.T) {
	noApply := func(t *testing.T, fx *fileFixture) {
		atStage(t, "apply-window", func() {
			if token := readUpdaterState(fx.state).AppliedToken; token != "" {
				t.Errorf("the state still names the token %q once the Update has decided to build", token)
			}
		})
		atStage(t, "apply", func() { // its result file cannot be made
			result := fx.log.Name() + apply.ResultSuffix
			if err := os.RemoveAll(result); err != nil {
				t.Error(err)
			}
			mkdirs(t, filepath.Join(result, "x"))
		})
	}
	exit := func(status string) func(*testing.T, *fileFixture) {
		return func(t *testing.T, fx *fileFixture) { touch(t, filepath.Join(fx.applyDir, "exit"), status) }
	}
	for _, tc := range []struct {
		name     string
		fail     func(*testing.T, *fileFixture)
		deferred bool
		unrun    bool // the apply does not run
	}{
		{name: "the apply fails", fail: exit("1")},
		{name: "the Update of a switched-off package ends before the apply", unrun: true, fail: func(t *testing.T, fx *fileFixture) {
			fx.settings["ingest"]["packageDisabled"] = true
			fx.place(t, `"tok-A"`)
			noApply(t, fx)
		}},
		{name: "the Update ends after it published, before the apply", unrun: true, fail: noApply},
		{name: "the apply refuses its request", fail: exit("2")},
		{name: "the apply defers", fail: exit("75"), deferred: true},
		{name: "the Update ends after the apply, before the record", fail: func(t *testing.T, fx *fileFixture) {
			// the store cannot save its index: the settle stops before it records anything
			atStage(t, "settle", func() { mkdirs(t, filepath.Join(fx.store, "index.json.tmp", "x")) })
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newFileFixture(t)
			if fx.waits(t) {
				t.Fatal("a file without a token holds a change pending")
			}
			fx.place(t, `"tok-0"`)
			if err := fx.update(t, Request{Trigger: "apply"}); err != nil {
				t.Fatal(err)
			}
			fx.place(t, `"tok-A"`)
			if !fx.waits(t) {
				t.Fatal("before any Update the change does not wait")
			}
			prev := boundary
			tc.fail(t, fx)
			if err := fx.update(t, Request{Trigger: "apply"}); err == nil || errors.Is(err, ErrDeferred) != tc.deferred {
				t.Fatalf("the Update ended with %v, want a failure (deferred: %t)", err, tc.deferred)
			}
			if ran := fx.applyRuns(t) == 2; ran == tc.unrun {
				t.Fatalf("this Update's apply ran: %t, want %t", ran, !tc.unrun)
			}
			if !fx.waits(t) {
				t.Error("the change no longer waits after an Update that did not succeed")
			}
			if fx.place(t, `"tok-0"`); !fx.waits(t) {
				t.Error("the earlier file, placed again, does not wait after an Update that did not succeed")
			}
			fx.place(t, `"tok-A"`)
			boundary = prev
			succeedApply(t, fx.loopFixture)
			for _, path := range []string{filepath.Join(fx.store, "index.json.tmp"), fx.log.Name() + apply.ResultSuffix} {
				if err := os.RemoveAll(path); err != nil {
					t.Fatal(err)
				}
			}
			if err := fx.update(t, Request{Trigger: "apply"}); err != nil {
				t.Fatal(err)
			}
			if fx.waits(t) {
				t.Error("the change still waits after an apply Update that succeeded")
			}
			if token := fx.request(t)["pendingToken"]; token != nil {
				t.Errorf("the apply's request names the token %v, want none: Core settles it itself", token)
			}
		})
	}
}

// WHEN an Update other than a walk of every feed applies THEN the change still waits (issue #4621), and it does after one
// outside the apply window; a manual Update of both scopes settles it, and so does the apply of a switched-off package. The file
// before it, placed again, waits after each of them but the one outside the window, which loads nothing.
func TestOnlyAWalkOfEveryFeedSettlesASettingsFilesToken(t *testing.T) {
	for _, tc := range []struct {
		name         string
		req          Request
		outside, off bool
		waits        bool
	}{
		{name: "manual, both scopes", req: Request{Trigger: "manual", Scope: "both", Force: "parse"}},
		{name: "apply with the package off", req: Request{Trigger: "apply"}, off: true},
		{name: "manual, ip", req: Request{Trigger: "manual", Scope: "ip", Force: "parse"}, waits: true},
		{name: "manual, dnsbl", req: Request{Trigger: "manual", Scope: "dnsbl", Force: "parse"}, waits: true},
		{name: "scheduled", req: Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}}, waits: true},
		{name: "scheduled, outside the window", req: Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}}, outside: true, waits: true},
		{name: "retry", req: Request{Trigger: "retry", Feeds: []string{"ipv4:A_v4"}}, waits: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newFileFixture(t)
			fx.place(t, `"tok-0"`)
			if err := fx.update(t, manual()); err != nil {
				t.Fatal(err)
			}
			if tc.outside {
				fx.settings["ingest"]["applyWindow"] = outsideWindow(t)
			}
			fx.settings["ingest"]["packageDisabled"] = tc.off
			fx.place(t, `"tok-A"`)
			runs := fx.applyRuns(t)
			if err := fx.update(t, tc.req); err != nil {
				t.Fatal(err)
			}
			if fx.applyRuns(t) != runs+1 {
				t.Fatalf("the apply ran %d times, want once", fx.applyRuns(t)-runs)
			}
			if got := fx.request(t)["pendingOutsideWindow"] == true; got != tc.outside {
				t.Fatalf("the apply's pendingOutsideWindow is %t, want %t", got, tc.outside)
			}
			if got := fx.waits(t); got != tc.waits {
				t.Errorf("after the Update the change waits: %t, want %t", got, tc.waits)
			}
			if fx.place(t, `"tok-0"`); fx.waits(t) == tc.outside {
				t.Errorf("the earlier file, placed again, waits: %t, want %t", tc.outside, !tc.outside)
			}
		})
	}
}

// WHEN the platform places a file with a new token while an Update runs THEN that Update settles the token it read, and the
// new change waits for the next one.
func TestATokenPlacedWhileAnUpdateRunsStillWaits(t *testing.T) {
	fx := newFileFixture(t)
	fx.place(t, `"tok-A"`)
	atStage(t, "work-list", func() { fx.place(t, `"tok-B"`) })
	if err := fx.update(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	if !fx.waits(t) {
		t.Error("the change placed during the Update does not wait")
	}
	fx.place(t, `"tok-A"`)
	if fx.waits(t) {
		t.Error("the token the Update read still waits")
	}
}

// WHEN files follow one another, each applied THEN one waits exactly when its token is not the one applied last; a file without
// a token waits for nothing, and once it is applied the file before it waits again; a token outside the rule waits until it is applied too.
func TestASettingsFileWaitsWhileItsTokenIsNotTheOneAppliedLast(t *testing.T) {
	fx := newFileFixture(t)
	for i, step := range []struct {
		token string
		waits bool
	}{{`"tok-A"`, true}, {`"tok-A"`, false}, {`"tok-B"`, true}, {`null`, false}, {`"tok-B"`, true}, {`"tok-B"`, false}, {`"tok-A"`, true}, {`"a b"`, true}, {`"a b"`, false},
		{`""`, true}} {
		fx.place(t, step.token)
		if got := fx.waits(t); got != step.waits {
			t.Errorf("step %d: a file with the token %s waits: %t, want %t", i, step.token, got, step.waits)
		}
		if err := fx.update(t, Request{Trigger: "apply"}); err != nil {
			t.Fatal(err)
		}
		if fx.waits(t) {
			t.Errorf("step %d: the token %s still waits after its apply", i, step.token)
		}
	}
}

package update

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Issue #4598 (owner, 2026-12-11): the Outpost only reports the apply's result; Core keeps every retry, under its Update lock.

// failApply makes the stand-in apply's next runs write line as their result and exit with status 1.
func failApply(t *testing.T, fx *loopFixture, line string) {
	t.Helper()
	touch(t, filepath.Join(fx.applyDir, "line"), line)
	touch(t, filepath.Join(fx.applyDir, "exit"), "1")
}

// succeedApply makes the stand-in apply's next runs write their own result line and exit with status 0.
func succeedApply(t *testing.T, fx *loopFixture) {
	t.Helper()
	for _, name := range []string{"line", "exit"} {
		if err := os.Remove(filepath.Join(fx.applyDir, name)); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
}

// owed is whether the Updater's state records an apply owed.
func owed(t *testing.T, fx *loopFixture) bool {
	t.Helper()
	var st map[string]any
	b, _ := os.ReadFile(filepath.Join(fx.state, updaterStateName))
	_ = json.Unmarshal(b, &st)
	return st["applyOwed"] == true
}

// locks is the state of the Update lock at each run of the stand-in apply since the file "lockpath" was written.
func locks(t *testing.T, fx *loopFixture) []string {
	t.Helper()
	b, _ := os.ReadFile(filepath.Join(fx.applyDir, "locks"))
	return strings.Fields(string(b))
}

// GIVEN an apply that loaded ip-set/Abuse/ipv4 at its generation, and a later apply of the same generation that reports
// the resource failed (a table operation the Outpost reports, such as a kill or a replace that failed)
// WHEN a scheduled Update with nothing due runs
// THEN Core starts the apply again, holding its Update lock, and gives it the failed resource.
func TestAResourceTheApplyReportsFailedIsAppliedAgainUnderTheUpdateLock(t *testing.T) {
	fx := newLoopFixture(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	failApply(t, fx, `{"version":2,"failed":[{"id":"ip-set/Abuse/ipv4","stage":"apply","message":"the table pfB_Abuse_v4 could not be removed"}]}`)
	if _, err := fx.run(t, Request{Trigger: "apply"}); err == nil {
		t.Fatal("run = nil, want the apply's failure")
	}
	succeedApply(t, fx)
	touch(t, filepath.Join(fx.applyDir, "lockpath"), fx.log.Name()+".lock")
	runs := fx.applyRuns(t)
	if _, err := fx.run(t, Request{Trigger: "scheduled"}); err != nil {
		t.Fatal(err)
	}
	if fx.applyRuns(t) != runs+1 {
		t.Fatalf("apply runs %d, want %d: the failed resource is applied again", fx.applyRuns(t), runs+1)
	}
	if got := requestIDs(fx.request(t)); !strings.Contains(strings.Join(got, " "), "ip-set/Abuse/ipv4") {
		t.Errorf("request ids = %q, want ip-set/Abuse/ipv4", got)
	}
	if got := locks(t, fx); len(got) != 1 || got[0] != "held" {
		t.Errorf("Update lock at the apply's runs = %q, want [held]", got)
	}
}

// GIVEN an apply that needed a firewall reload and could not launch it (reloadLaunched false)
// WHEN a scheduled Update with nothing due runs
// THEN Core starts the apply again under its Update lock and asks it for the reload ("reload": true); once an apply
// succeeded with the reload launched, the next scheduled Update has nothing to apply.
func TestAReloadTheApplyCouldNotLaunchIsRequestedAgainUntilOneIsLaunched(t *testing.T) {
	fx := newLoopFixture(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	failApply(t, fx, `{"version":2,"failed":[{"id":"ip-set/Abuse/ipv4","stage":"apply","message":"the firewall reload could not be launched"}],"ipChanged":true,"reloadLaunched":false}`)
	if _, err := fx.run(t, Request{Trigger: "apply"}); err == nil {
		t.Fatal("run = nil, want the apply's failure")
	}
	if reload, ok := fx.request(t)["reload"]; ok {
		t.Fatalf("before: the failed apply's own request holds reload %v, want none", reload)
	}
	succeedApply(t, fx) // the stand-in launches the reload a request asks for
	touch(t, filepath.Join(fx.applyDir, "lockpath"), fx.log.Name()+".lock")
	runs := fx.applyRuns(t)
	if _, err := fx.run(t, Request{Trigger: "scheduled"}); err != nil {
		t.Fatal(err)
	}
	if fx.applyRuns(t) != runs+1 {
		t.Fatalf("apply runs %d, want %d: the reload is owed", fx.applyRuns(t), runs+1)
	}
	if reload := fx.request(t)["reload"]; reload != true {
		t.Errorf("request reload = %v, want true", reload)
	}
	if got := locks(t, fx); len(got) != 1 || got[0] != "held" {
		t.Errorf("Update lock at the apply's runs = %q, want [held]", got)
	}
	if _, err := fx.run(t, Request{Trigger: "scheduled"}); err != nil {
		t.Fatal(err)
	}
	if fx.applyRuns(t) != runs+1 {
		t.Errorf("apply runs %d, want %d: the launched reload settled the debt", fx.applyRuns(t), runs+1)
	}
}

// GIVEN an apply that failed with no resource to name: the DNSBL accounting failed (a line without failures), the result
// line was not written, or the apply threw (no line)
// WHEN a scheduled Update with nothing due runs
// THEN Core starts the apply again under its Update lock; once one succeeded, nothing is owed and none runs.
func TestAFailedApplyIsOwedUntilOneSucceeds(t *testing.T) {
	for name, line := range map[string]string{
		"the DNSBL accounting failed": `{"version":2,"dnsblChanged":true}`,
		"no result line":              "",
	} {
		t.Run(name, func(t *testing.T) {
			fx := newLoopFixture(t)
			if _, err := fx.run(t, manual()); err != nil {
				t.Fatal(err)
			}
			if owed(t, fx) {
				t.Fatal("before: an apply is owed after one that succeeded")
			}
			failApply(t, fx, line)
			if _, err := fx.run(t, Request{Trigger: "apply"}); err == nil {
				t.Fatal("run = nil, want the apply's failure")
			}
			if !owed(t, fx) {
				t.Error("after the failed apply no apply is owed")
			}
			succeedApply(t, fx)
			touch(t, filepath.Join(fx.applyDir, "lockpath"), fx.log.Name()+".lock")
			runs := fx.applyRuns(t)
			if _, err := fx.run(t, Request{Trigger: "scheduled"}); err != nil {
				t.Fatal(err)
			}
			if fx.applyRuns(t) != runs+1 {
				t.Fatalf("apply runs %d, want %d: the failed apply is owed", fx.applyRuns(t), runs+1)
			}
			if got := locks(t, fx); len(got) != 1 || got[0] != "held" {
				t.Errorf("Update lock at the apply's runs = %q, want [held]", got)
			}
			if owed(t, fx) {
				t.Error("an apply is still owed after one succeeded")
			}
			if _, err := fx.run(t, Request{Trigger: "scheduled"}); err != nil {
				t.Fatal(err)
			}
			if fx.applyRuns(t) != runs+1 {
				t.Errorf("apply runs %d, want %d: nothing is owed", fx.applyRuns(t), runs+1)
			}
		})
	}
}

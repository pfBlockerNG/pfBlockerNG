package update

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Issue #4598 (owner, 2026-12-11): the Outpost only reports the apply's result; Core keeps every retry, under its Update lock.
// The scheduler retries an owed apply with an apply Update (scheduler.TestAnOwedApplyMakesAQuietQuarterHourAnApply), which
// builds what the apply needs, the DNSBL data included.

// failApply makes the stand-in apply's next runs write line as their result and exit with status exit.
func failApply(t *testing.T, fx *loopFixture, line, exit string) {
	t.Helper()
	touch(t, filepath.Join(fx.applyDir, "line"), line)
	touch(t, filepath.Join(fx.applyDir, "exit"), exit)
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

// GIVEN an apply that failed: a resource failed, the DNSBL accounting failed (a line without failures), the result line was
// not written, the apply crashed, or it exited 0 with a result Core cannot read
// WHEN a scheduled Update with nothing due runs, then the apply Update the scheduler asks for while an apply is owed
// THEN the scheduled Update applies nothing and the apply stays owed; the apply Update applies again under the Update lock,
// with the DNSBL data, and pays the debt: a scheduled Update with nothing due applies nothing after it.
func TestAFailedApplyIsOwedUntilAnApplySucceeds(t *testing.T) {
	for _, tc := range []struct{ name, line, exit string }{
		{"a resource failed", `{"version":2,"failed":[{"id":"ip-set/Abuse/ipv4","stage":"apply","message":"the table pfB_Abuse_v4 could not be replaced"}]}`, "1"},
		{"the DNSBL accounting failed", `{"version":2,"dnsblChanged":true}`, "1"},
		{"no result line", "", "1"},
		{"the apply crashed", "", "255"},
		{"an unreadable result", "{bad}", "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newLoopFixture(t)
			if _, err := fx.run(t, manual()); err != nil {
				t.Fatal(err)
			}
			if owed(t, fx) {
				t.Fatal("before: an apply is owed after one that succeeded")
			}
			failApply(t, fx, tc.line, tc.exit)
			if _, err := fx.run(t, Request{Trigger: "apply"}); err == nil {
				t.Fatal("run = nil, want the apply's failure")
			}
			if !owed(t, fx) {
				t.Fatal("after the failed apply no apply is owed")
			}
			succeedApply(t, fx)
			runs := fx.applyRuns(t)
			if _, err := fx.run(t, Request{Trigger: "scheduled"}); err != nil {
				t.Fatal(err)
			}
			if fx.applyRuns(t) != runs || !owed(t, fx) {
				t.Fatalf("a scheduled Update with nothing due: apply runs %d (want %d), owed %v (want true): it builds no DNSBL data",
					fx.applyRuns(t), runs, owed(t, fx))
			}
			touch(t, filepath.Join(fx.applyDir, "lockpath"), fx.log.Name()+".lock")
			if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
				t.Fatal(err)
			}
			if fx.applyRuns(t) != runs+1 {
				t.Fatalf("apply runs %d, want %d", fx.applyRuns(t), runs+1)
			}
			if d, _ := fx.request(t)["dnsbl"].(map[string]any); d == nil {
				t.Errorf("the retry's request holds no DNSBL data: %v", fx.request(t)["dnsbl"])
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

// GIVEN an apply that needed a firewall reload and could not launch it (reloadLaunched false)
// WHEN the next apply runs, and it launches the reload but fails a resource of its own
// THEN that apply asks for the reload ("reload": true), and the one after it does not: a launched reload pays its debt,
// whatever else the apply failed.
func TestAnOwedReloadIsAskedForUntilOneIsLaunched(t *testing.T) {
	fx := newLoopFixture(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	failApply(t, fx, `{"version":2,"failed":[{"id":"ip-set/Abuse/ipv4","stage":"apply","message":"the firewall reload could not be launched"}],"ipChanged":true,"reloadLaunched":false}`, "1")
	if _, err := fx.run(t, Request{Trigger: "apply"}); err == nil {
		t.Fatal("run = nil, want the apply's failure")
	}
	if reload, ok := fx.request(t)["reload"]; ok {
		t.Fatalf("before: the failed apply's own request holds reload %v, want none", reload)
	}
	failApply(t, fx, `{"version":2,"failed":[{"id":"ip-set/Abuse/ipv4","stage":"apply","message":"the table pfB_Abuse_v4 could not be replaced"}],"ipChanged":true,"reloadLaunched":true}`, "1")
	if _, err := fx.run(t, Request{Trigger: "apply"}); err == nil {
		t.Fatal("run = nil, want the apply's failure")
	}
	if reload := fx.request(t)["reload"]; reload != true {
		t.Fatalf("the retry's request reload = %v, want true", reload)
	}
	succeedApply(t, fx)
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	if reload, ok := fx.request(t)["reload"]; ok {
		t.Errorf("request reload = %v after a launched reload, want none", reload)
	}
}

// GIVEN an apply owed after the DNSBL accounting failed
// WHEN a manual Update of the ip scope applies, and succeeds
// THEN the apply stays owed: that apply held no DNSBL data, so it could not make the accounting good.
func TestAnApplyOfTheIPScopeLeavesTheApplyOwed(t *testing.T) {
	fx := newLoopFixture(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	failApply(t, fx, `{"version":2,"dnsblChanged":true}`, "1")
	if _, err := fx.run(t, Request{Trigger: "apply"}); err == nil {
		t.Fatal("run = nil, want the apply's failure")
	}
	succeedApply(t, fx)
	runs := fx.applyRuns(t)
	if _, err := fx.run(t, Request{Trigger: "manual", Scope: "ip", Force: "parse"}); err != nil {
		t.Fatal(err)
	}
	if fx.applyRuns(t) != runs+1 || fx.request(t)["scope"] != "ip" {
		t.Fatalf("before: apply runs %d (want %d), scope %v (want ip)", fx.applyRuns(t), runs+1, fx.request(t)["scope"])
	}
	if !owed(t, fx) {
		t.Error("an apply of the ip scope paid the owed apply")
	}
}

package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Issue #5713: a settings file carries the token of a change that waits for an apply, so the change survives a restart of Core
// and of the platform.

// tokenDocument is settingsDocument at revision 5 with the JSON value token as its pendingToken.
func tokenDocument(t *testing.T, token string, values map[string]any) string {
	t.Helper()
	var doc map[string]json.RawMessage
	if err := json.Unmarshal([]byte(settingsDocument(t, 5, values)), &doc); err != nil {
		t.Fatal(err)
	}
	doc["pendingToken"] = json.RawMessage(token)
	return jsonString(t, doc)
}

// fileWaits is GetUpdate's pendingApply; it fails when a change that does not wait is answered as anything but no member.
func fileWaits(t *testing.T, c *runningCore) bool {
	t.Helper()
	got := c.post("GetUpdate", `{}`)
	var v map[string]json.RawMessage
	if got.status != http.StatusOK || json.Unmarshal(got.body, &v) != nil {
		t.Fatalf("GetUpdate = %d %s", got.status, got.body)
	}
	if member, ok := v["pendingApply"]; ok && string(member) != "true" {
		t.Errorf("GetUpdate answers pendingApply %s, want true or no member", member)
	}
	return string(v["pendingApply"]) == "true"
}

// tokenCore prepares a Core over a settings file whose scheduler runs held quarter hours with no item due. start starts it (again)
// over the same state directory; quarter runs one quarter hour and returns the trigger of the last Update.
func tokenCore(t *testing.T, document string) (f *fakeUpdate, file string, start func() *runningCore, quarter func(*runningCore) string) {
	t.Helper()
	q := holdQuarters(t)
	f = newFakeUpdate(t)
	f.release()
	dir := scratchDir(t)
	file = filepath.Join(scratchDir(t), "pfblockerng.json")
	replaceFile(t, file, document, 0o600)
	state := filepath.Join(dir, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	done := `{"last_completed_occurrence":4102444800,"completion_outcome":"success"}`
	if err := os.WriteFile(filepath.Join(state, "schedule_state.json"), []byte(`{"schema":1,"items":{"extra:dcc":`+done+
		`,"extra:bl":`+done+`}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	flags, _ := loopFlags(t)
	start = func() *runningCore {
		t.Helper()
		armed := q.armed.Load()
		c := startCore(t, dir, append([]string{"--update-cmd", f.path, "--update-loop", "--settings-file", file}, flags...)...)
		waitFor(t, func() bool { return q.armed.Load() == armed+1 })
		return c
	}
	quarter = func(c *runningCore) string {
		t.Helper()
		armed := q.armed.Load()
		select {
		case q.fire <- time.Now():
		case <-time.After(watchdog):
			t.Fatalf("STUCK: the scheduler loop did not take the quarter hour within the %v watchdog", watchdog)
		}
		waitFor(t, func() bool { return q.armed.Load() == armed+1 }) // the evaluation is over: what it started is admitted
		if v := c.getUpdate(""); v.Update != nil {
			return v.Update.Trigger
		}
		return ""
	}
	return f, file, start, quarter
}

// GIVEN a settings file with a new token
// WHEN Core restarts before any Update applied it, and its quarter hour comes
// THEN GetUpdate answers that the change waits until the apply Update the quarter hour starts has succeeded; no later quarter
// hour, restart or notice of the same file starts another.
func TestASettingsFilesWaitingChangeSurvivesARestart(t *testing.T) {
	f, file, start, quarter := tokenCore(t, tokenDocument(t, `"tok-A"`, nil))
	c := start()
	if !fileWaits(t, c) {
		t.Error("before the restart GetUpdate does not answer that the change waits")
	}
	c.stop()
	c = start()
	if got := quarter(c); got != "apply" {
		t.Fatalf("the quarter hour after the restart started %q, want an apply Update", got)
	}
	if end := c.waitFinished("apply"); end.Update.Result != "success" {
		t.Fatalf("the apply Update ended %q\n%s", end.Update.Result, end.Log)
	}
	if fileWaits(t, c) {
		t.Error("GetUpdate still answers a waiting change after its apply")
	}
	runs := f.runs()
	quarter(c)
	c.stop()
	c = start()
	replaceFile(t, file, tokenDocument(t, `"tok-A"`, nil), 0o600)
	snapshotOf(t, c.post("SettingsChanged", `{"pendingApply":true}`))
	quarter(c)
	if v := c.getUpdate(""); f.runs() != runs || v.Running || fileWaits(t, c) {
		t.Errorf("the token applied last started an Update: apply runs %d (want %d), last %+v", f.runs(), runs, v.Update)
	}
}

// WHEN the platform tells Core of a file with a new token THEN pendingApply starts its apply Update at once, and an apply that
// fails leaves the change waiting for the quarter hour.
func TestANoticeOfASettingsFilesTokenStartsItsApply(t *testing.T) {
	f, file, start, quarter := tokenCore(t, settingsDocument(t, 4, nil))
	c := start()
	if fileWaits(t, c) {
		t.Fatal("a file without a token is answered as a waiting change")
	}
	f.exit(2)
	replaceFile(t, file, tokenDocument(t, `"tok-A"`, nil), 0o600)
	snapshotOf(t, c.post("SettingsChanged", `{"pendingApply":true}`))
	if v := c.getUpdate(""); v.Update == nil || v.Update.Trigger != "apply" {
		t.Fatalf("after the notice the last Update is %+v, want an apply", v.Update)
	}
	if end := c.waitFinished("apply"); end.Update.Result != "failed" || !fileWaits(t, c) {
		t.Fatalf("the apply Update ended %q, the change waits: %t; want failed and true", end.Update.Result, fileWaits(t, c))
	}
	f.exit(0)
	quarter(c)
	waitFor(t, func() bool { return c.waitFinished("apply").Update.Result == "success" })
	if fileWaits(t, c) {
		t.Error("the change still waits after an apply that succeeded")
	}
}

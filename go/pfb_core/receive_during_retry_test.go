package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Issue #4621 (owner, 2026-12-11: design A): only a walk of every feed carries and settles an HA receive's pending change. A
// receive that lands after the quarter hour chose a `retry` Update, and before that Update read the settings, must not lend
// the retry its pending token: the retry's walk takes the failed feed alone and never builds the group the receive added,
// so its apply must not settle the change. The change stays pending, and the next quarter hour starts the `apply` Update
// that builds the new group and carries the receive's token.
//
// Scenario: a retry Update admitted before the receive lands
//
//	Given a failed feed Feed1 in group Alpha and nothing else due, so the quarter hour asks for a retry
//	And an HA receive that adds the group Beta (update frequency Never) with pending token rx1, landing while the gate's
//	    Launch reads the settings again, and that asks for no apply Update itself
//	When the retry Update finishes, and the platform settles whatever token its apply carried
//	Then the retry's apply request carries no pending token
//	And the next quarter hour starts an apply Update whose request carries rx1 and names Beta
func TestARetryUpdateLeavesAReceivesPendingChangeToItsOwnApply(t *testing.T) {
	group := func(name, header, frequency string) map[string]any {
		return map[string]any{"name": name, "action": "Deny_Inbound", "updateFrequency": frequency,
			"feeds": []any{map[string]any{"header": header, "state": "enabled", "url": "https://example.org/" + header + ".txt"}}}
	}
	doc := func(revision int, pending bool, groups ...any) string {
		d := map[string]any{"version": 1, "revision": revision, "settings": map[string]any{
			"schedule":   map[string]any{"scheduledUpdates": true},
			"feeds/ipv4": map[string]any{"groups": groups}}}
		if pending {
			d["platform"] = map[string]any{"pendingToken": "rx1", "pendingApply": true}
		}
		b, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	alpha, beta := group("Alpha", "Feed1", "01hour"), group("Beta", "Feed2", "Never")
	received := doc(6, true, alpha, beta)
	settled := doc(6, false, alpha, beta) // what the platform reports once an apply that carried rx1 succeeded

	q := holdQuarters(t)
	f := newFakeUpdate(t) // not released yet: the retry holds the gate until the receive's notice is answered
	adapter := newFakeAdapter(t, doc(5, false, alpha))
	flags, paths := loopFlags(t)
	folder := filepath.Join(paths["dbDir"].(string), "original")
	if err := os.MkdirAll(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "Feed1_v4.fail"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	dir := scratchDir(t)
	state := filepath.Join(dir, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	// nothing is due: the feed and the Extras finished an occurrence later than any of today's
	done := `{"last_completed_occurrence":4102444800,"completion_outcome":"success"}`
	if err := os.WriteFile(filepath.Join(state, "schedule_state.json"), []byte(`{"schema":1,"items":{"ipv4:Feed1_v4":`+done+
		`,"extra:dcc":`+done+`,"extra:bl":`+done+`}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c := startCore(t, dir, append([]string{"--update-cmd", f.path, "--update-loop", "--settings-backend-cmd", adapter.path}, flags...)...)
	waitFor(t, func() bool { return q.armed.Load() == 1 })
	// Once armed, the evaluation's package-off read is the first read and the gate's Launch reload the second: the second
	// blocks until the test lets it go, which is where the receive lands.
	adapter.script(`cat > "$D/req"; echo run >> "$D/runs"
if [ -e "$D/arm" ]; then echo x >> "$D/armed"; if [ "$(wc -l < "$D/armed")" -eq 2 ]; then touch "$D/blocked"; while [ ! -e "$D/go" ]; do sleep 0.05; done; fi; fi
cat "$D/reply"`)
	if err := os.WriteFile(filepath.Join(adapter.dir, "arm"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	fire := func() {
		t.Helper()
		select {
		case q.fire <- time.Now():
		case <-time.After(watchdog):
			t.Fatalf("STUCK: the scheduler loop did not take the quarter hour within the %v watchdog", watchdog)
		}
	}
	fire()
	waitFor(t, func() bool { _, err := os.Stat(filepath.Join(adapter.dir, "blocked")); return err == nil })
	if v := c.getUpdate(""); !v.Running || v.Update == nil || v.Update.Trigger != "retry" {
		t.Fatalf("before the receive, the running Update is %+v, want a running retry", v)
	}
	adapter.reply(received) // the HA receive writes config.xml and the pending marker
	notice := make(chan reply, 1)
	go func() { notice <- c.post("SettingsChanged", `{}`) }() // asks for no apply: one refused now would start at the retry's end (#5868)
	if err := os.WriteFile(filepath.Join(adapter.dir, "go"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-notice:
		if r.status != http.StatusOK {
			t.Fatalf("the receive's SettingsChanged = %d %s, want 200", r.status, r.body)
		}
	case <-time.After(watchdog):
		t.Fatalf("STUCK: the receive's SettingsChanged was not answered within the %v watchdog", watchdog)
	}
	f.release()
	end := c.waitFinished("retry")
	if end.Update.Result != "success" {
		t.Fatalf("the retry Update ended %q, want success\n%s", end.Update.Result, end.Log)
	}
	retry := f.request()
	if strings.Contains(retry, `"pendingToken"`) {
		t.Errorf("the retry's apply request carries a pending token, want none: its walk did not build Beta\n%s", retry)
		adapter.reply(settled) // the platform settles the token the apply carried (pfb_apply_settle)
	}

	fire()
	waitFor(t, func() bool { return q.armed.Load() == 3 }) // the evaluation is over: what it started is admitted
	// the last Update GetUpdate reports is the retry's unless the quarter hour started another
	if v := c.getUpdate(""); v.Update == nil || v.Update.Trigger != "apply" {
		t.Fatalf("the last Update after the next quarter hour is %+v, want an apply for the receive's pending change", v.Update)
	}
	c.waitFinished("apply")
	apply := f.request()
	if !strings.Contains(apply, `"pendingToken":"rx1"`) || !strings.Contains(apply, `"ip-set/Beta/`) {
		t.Fatalf("the apply's request = %s, want the receive's token rx1 and the group Beta", apply)
	}
}

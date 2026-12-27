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

// Issue #6095: an Update runs with the settings as they are when it starts. A receive that lands after the quarter hour chose a `retry` Update,
// and before that Update read the settings, is built by it: a retry with a change waiting does all that an apply does, and hands its apply the
// change's token, by which that settles it.
//
// Scenario: a retry Update admitted before the receive lands
//
//	Given a failed feed Feed1 in group Alpha and nothing else due, so the quarter hour asks for a retry
//	And an HA receive that adds the group Beta (update frequency Never) with pending token rx1, landing while the gate's
//	    Launch reads the settings again, and whose own notice finds the gate busy
//	When the retry Update finishes
//	Then its apply request carries rx1 and names Beta
func TestARetryUpdateBuildsAReceivesPendingChangeAndHandsOverItsToken(t *testing.T) {
	delay := retryApplyDelay
	t.Cleanup(func() { retryApplyDelay = delay })
	retryApplyDelay = time.Hour // the apply that the refused notice asks for would replace the retry that this test reads
	feed := func(id, name, frequency string) map[string]any {
		return map[string]any{"id": id, "name": name, "updateFrequency": frequency, "url": "https://example.org/" + name + ".txt"}
	}
	group := func(name, feed string) map[string]any {
		return map[string]any{"name": name, "action": "Deny_Inbound", "entries": []any{map[string]any{"ref": feed}}}
	}
	doc := func(revision int, pending bool, feeds, groups []any) string {
		d := map[string]any{"version": 1, "revision": revision, "settings": map[string]any{
			"schedule":   map[string]any{"scheduledUpdates": true},
			"feeds/ipv4": map[string]any{"feeds": feeds, "groups": groups}}}
		if pending {
			d["platform"] = map[string]any{"pendingToken": "rx1", "pendingApply": true}
		}
		b, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	feeds := []any{feed(feed1ID, "Feed1", "01hour"), feed(feedID("Feed2"), "Feed2", "Never")}
	groups := []any{group("Alpha", feed1ID), group("Beta", feedID("Feed2"))}
	received := doc(6, true, feeds, groups)

	q := holdQuarters(t)
	f := newFakeUpdate(t) // not released yet: the retry holds the gate until the receive's notice is answered
	adapter := newFakeAdapter(t, doc(5, false, feeds[:1], groups[:1]))
	flags, paths := loopFlags(t)
	folder := filepath.Join(paths["dbDir"].(string), "original")
	if err := os.MkdirAll(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, feed1ID+".fail"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	dir := scratchDir(t)
	state := filepath.Join(dir, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	// nothing is due: the feed and the Extras finished an occurrence later than any of today's
	done := `{"last_completed_occurrence":4102444800,"completion_outcome":"success"}`
	if err := os.WriteFile(filepath.Join(state, "schedule_state.json"), []byte(`{"schema":1,"items":{"`+feed1+`":`+done+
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
	go func() { notice <- c.post("SettingsChanged", `{"pendingApply":true}`) }()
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
	if retry := f.request(); !strings.Contains(retry, `"pendingToken":"rx1"`) || !strings.Contains(retry, `"ip-set/Beta/`) {
		t.Fatalf("the retry's request = %s, want the receive's token rx1 and the group Beta", retry)
	}
}

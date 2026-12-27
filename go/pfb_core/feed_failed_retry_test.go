package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Issue #4599: Core starts the retry of a failed feed itself (the PHP tick asked for it before). A fail marker its feed stage
// left in the feed's folder ("<db>/original" for IP feeds, "<db>/dnsbl" for DNSBL feeds) for a feed that scheduled updates run
// makes a quarter hour with nothing else due a `retry` Update, as a missing DNSBL manifest does; a marker that names no
// scheduled feed starts nothing. The retry is scheduled work: the off switch holds it back, as it held back the cron tick.
// A change that waits for an apply comes first, as the tick's apply did: a retry's apply would settle it without building it.
// Issue #5029: the switch stops a due feed's Update before it starts. One that started and then skipped itself would refuse,
// or take the place of, an Update asked for at that moment.
func TestAQuarterHourStartsARetryUpdateForAFailedFeed(t *testing.T) {
	for _, tc := range []struct {
		name, folder, marker string
		off, pending         bool   // the scheduled-work off switch is present; the platform reports a pending change
		due                  bool   // the feed is due
		want                 string // the trigger of the Update the quarter hour started, "" for none
	}{
		{name: "an enabled IPv4 feed failed", folder: "original", marker: feed1ID + ".fail", want: "retry"},
		{name: "a marker that names no scheduled feed", folder: "original", marker: feedID("Other") + ".fail"},
		{name: "an IPv4 feed's marker in the DNSBL folder", folder: "dnsbl", marker: feed1ID + ".fail"},
		{name: "a failed feed with scheduled work off", folder: "original", marker: feed1ID + ".fail", off: true},
		{name: "a failed feed and a pending change", folder: "original", marker: feed1ID + ".fail", pending: true, want: "apply"},
		{name: "a due feed", folder: "original", marker: feedID("Other") + ".fail", due: true, want: "scheduled"},
		{name: "a due feed with scheduled work off", folder: "original", marker: feedID("Other") + ".fail", due: true, off: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := holdQuarters(t)
			f := newFakeUpdate(t)
			f.release()
			doc := map[string]any{"version": 1, "revision": 5, "settings": map[string]any{
				"ingest":   map[string]any{"scheduledWorkDisabled": tc.off},
				"schedule": map[string]any{"scheduledUpdates": true},
				"feeds/ipv4": map[string]any{
					"feeds":  []any{map[string]any{"id": feed1ID, "name": "Feed1", "updateFrequency": "01hour", "url": "https://example.org/f.txt"}},
					"groups": []any{map[string]any{"name": "Alpha", "action": "Deny_Inbound", "entries": []any{map[string]any{"ref": feed1ID}}}}}}}
			if tc.pending {
				doc["platform"] = map[string]any{"pendingToken": "tok", "pendingApply": true}
			}
			reply, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			adapter := newFakeAdapter(t, string(reply))
			flags, paths := loopFlags(t)
			folder := filepath.Join(paths["dbDir"].(string), tc.folder)
			if err := os.MkdirAll(folder, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(folder, tc.marker), nil, 0o644); err != nil {
				t.Fatal(err)
			}
			original := filepath.Join(paths["dbDir"].(string), "original")
			if err := os.MkdirAll(original, 0o755); err != nil {
				t.Fatal(err)
			}
			replaceFile(t, filepath.Join(original, feed1ID+".orig"), "192.0.2.1\n", 0o644) // a missing one starts a retry too (issue #6116)
			dir := scratchDir(t)
			state := filepath.Join(dir, "state")
			if err := os.Mkdir(state, 0o700); err != nil {
				t.Fatal(err)
			}
			// not due: finished an occurrence later than any of today's, as the Extras did
			done := `{"last_completed_occurrence":4102444800,"completion_outcome":"success"}`
			feed := done
			if tc.due {
				feed = `{"last_completed_occurrence":1,"completion_outcome":"success"}`
			}
			if err := os.WriteFile(filepath.Join(state, "schedule_state.json"), []byte(`{"schema":1,"items":{"`+feed1+`":`+feed+
				`,"extra:dcc":`+done+`,"extra:bl":`+done+`}}`), 0o600); err != nil {
				t.Fatal(err)
			}
			c := startCore(t, dir, append([]string{"--update-cmd", f.path, "--update-loop", "--settings-backend-cmd", adapter.path}, flags...)...)
			waitFor(t, func() bool { return q.armed.Load() == 1 })
			wantJSON(t, c.post("GetUpdate", `{}`), http.StatusOK, `{"running":false,"update":null,"log":"","next":"0"}`) // before: none
			select {
			case q.fire <- time.Now():
			case <-time.After(watchdog):
				t.Fatalf("STUCK: the scheduler loop did not take the quarter hour within the %v watchdog", watchdog)
			}
			waitFor(t, func() bool { return q.armed.Load() == 2 }) // the evaluation is over: what it started is admitted
			v := c.getUpdate("")
			got := ""
			if v.Update != nil {
				got = v.Update.Trigger
			}
			if got != tc.want {
				t.Fatalf("with %s in %s, the quarter hour started an Update of trigger %q, want %q", tc.marker, tc.folder, got, tc.want)
			}
			if got != "" {
				c.waitFinished(got)
			}
		})
	}
}

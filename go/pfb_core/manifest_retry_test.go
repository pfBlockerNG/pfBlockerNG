package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// issue #2607, kept by the cutover (#3977): DNSBL on and no dnsbl/manifest in the store leaves pfB-DNS matching nothing, so
// the quarter hour starts a `retry` Update though no feed or Extra is due (the PHP tick's rule, which the cutover moved to
// Core: the Updater's work list makes such an Update walk, ManifestMissing). Issue #4599: a change that waits for an apply
// comes first, as the tick's apply did; the apply builds the DNSBL data too (#4598), and a retry would settle the pending
// change without building it.
func TestAQuarterHourStartsARetryUpdateWhileDNSBLIsOnAndTheStoreHoldsNoManifest(t *testing.T) {
	for _, tc := range []struct {
		name    string
		pending bool
		want    string
	}{
		{name: "nothing waits", want: "retry"},
		{name: "a change waits for an apply", pending: true, want: "apply"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := holdQuarters(t)
			f := newFakeUpdate(t)
			f.release()
			doc := map[string]any{"version": 1, "revision": 5, "settings": map[string]any{
				"dns": map[string]any{"pfbDnsEnabled": true}, "policy/dnsbl": map[string]any{"enabled": true}}}
			if tc.pending {
				doc["platform"] = map[string]any{"pendingToken": "tok", "pendingApply": true}
			}
			reply, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			adapter := newFakeAdapter(t, string(reply))
			flags, _ := loopFlags(t)
			dir := scratchDir(t)
			state := filepath.Join(dir, "state")
			if err := os.Mkdir(state, 0o700); err != nil {
				t.Fatal(err)
			}
			// nothing else is due: the daily dcc, the one entry of these settings, finished an occurrence later than any of today's
			if err := os.WriteFile(filepath.Join(state, "schedule_state.json"),
				[]byte(`{"schema":1,"items":{"extra:dcc":{"last_completed_occurrence":4102444800,"completion_outcome":"success"}}}`), 0o600); err != nil {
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
			if v := c.getUpdate(""); v.Update == nil || v.Update.Trigger != tc.want {
				t.Fatalf("GetUpdate after the quarter hour = %+v, want a %s Update", v.Update, tc.want)
			}
			c.waitFinished(tc.want)
		})
	}
}

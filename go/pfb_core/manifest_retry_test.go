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
// Core: the Updater's work list makes such an Update walk, ManifestMissing).
func TestAQuarterHourStartsARetryUpdateWhileDNSBLIsOnAndTheStoreHoldsNoManifest(t *testing.T) {
	q := holdQuarters(t)
	f := newFakeUpdate(t)
	f.release()
	reply, err := json.Marshal(map[string]any{"version": 1, "revision": 5, "settings": map[string]any{
		"dns": map[string]any{"pfbDnsEnabled": true}, "policy/dnsbl": map[string]any{"enabled": true}}})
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
	if v := c.getUpdate(""); v.Update == nil || v.Update.Trigger != "retry" {
		t.Fatalf("GetUpdate after the quarter hour = %+v, want a retry Update", v.Update)
	}
	c.waitFinished("retry")
}

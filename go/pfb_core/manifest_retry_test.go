package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
)

// issue #2607, kept by the cutover (#3977): DNSBL on and no dnsbl/manifest in the store leaves pfB-DNS matching nothing, so
// the quarter hour starts a `retry` Update though no feed or Extra is due (the PHP tick's rule, which the cutover moved to
// Core: the Updater's work list makes such an Update walk, ManifestMissing). Issue #4599: a change that waits for an apply
// comes first when nothing is due, as the tick's apply did; the apply builds the DNSBL data too (#4598). Issue #5029: the scheduled-work off switch holds the retry back.
// Issue #4986: a DNSBL snapshot that does not load starts one as well.
func TestAQuarterHourStartsARetryUpdateWhileDNSBLIsOnAndTheStoreHoldsNoManifest(t *testing.T) {
	for _, tc := range []struct {
		name         string
		pending, off bool
		snapshot     string // with a manifest in the store: what is wrong with the snapshot, "" for no manifest
		want         string // the trigger of the Update the quarter hour started, "" for none
	}{
		{name: "nothing waits", want: "retry"},
		{name: "a change waits for an apply", pending: true, want: "apply"},
		{name: "scheduled work is off", off: true},
		{name: "the snapshot is damaged", snapshot: "damaged", want: "retry"},
		{name: "the snapshot is good", snapshot: "nothing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := holdQuarters(t)
			f := newFakeUpdate(t)
			f.release()
			doc := map[string]any{"version": 1, "revision": 5, "settings": map[string]any{
				"ingest": map[string]any{"scheduledWorkDisabled": tc.off},
				"dns":    map[string]any{"pfbDnsEnabled": true}, "policy/dnsbl": map[string]any{"enabled": true}}}
			if tc.pending {
				doc["platform"] = map[string]any{"pendingToken": "tok", "pendingApply": true}
			}
			reply, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			adapter := newFakeAdapter(t, string(reply))
			flags, paths := loopFlags(t)
			dir := scratchDir(t)
			state := filepath.Join(dir, "state")
			if err := os.Mkdir(state, 0o700); err != nil {
				t.Fatal(err)
			}
			if tc.snapshot != "" {
				path := filepath.Join(state, "dnsbl.snapshot")
				if _, err := dnsbl.Publish(resources.Open(paths["resourceDir"].(string)), blockingSet("old.example")); err != nil {
					t.Fatal(err)
				}
				writeSnapshot(t, path, blockingSet("old.example"))
				if tc.snapshot == "damaged" {
					replaceFile(t, path, "damaged", 0o600)
				}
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
			v, got := c.getUpdate(""), ""
			if v.Update != nil {
				got = v.Update.Trigger
			}
			if got != tc.want {
				t.Fatalf("the quarter hour started an Update of trigger %q, want %q", got, tc.want)
			}
			if got != "" {
				c.waitFinished(got)
			}
		})
	}
}

// Scenario (#4986): an Update that cannot write the snapshot (no disk space, too little memory for the lists) does not run at each quarter hour.
// Given a damaged snapshot, When the scheduler asks again and again, Then it is told once a day; after a good snapshot the next damage is told
// at once.
func TestASnapshotThatStaysDamagedIsBuiltAgainOnceADay(t *testing.T) {
	dir := scratchDir(t)
	storeDir := filepath.Join(dir, "store")
	if err := os.Mkdir(storeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	store := resources.Open(storeDir)
	if _, err := dnsbl.Publish(store, blockingSet("old.example")); err != nil {
		t.Fatal(err)
	}
	path, now := filepath.Join(dir, "dnsbl.snapshot"), time.Unix(1_800_000_000, 0)
	unbuilt := dnsblUnbuilt(store, path, func() time.Time { return now })
	expect := func(when string, want bool) {
		t.Helper()
		if got := unbuilt(); got != want {
			t.Errorf("%s: %t, want %t", when, got, want)
		}
	}
	replaceFile(t, path, "damaged", 0o600)
	expect("damaged", true)
	now = now.Add(15 * time.Minute)
	expect("a quarter hour later", false)
	now = now.Add(24 * time.Hour)
	expect("a day later", true)
	writeSnapshot(t, path, blockingSet("old.example"))
	expect("built", false)
	replaceFile(t, path, "damaged", 0o600)
	expect("damaged again", true)
}

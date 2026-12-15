package main

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// WHEN a worker that outlived its Core left a successful result, and a GetUpdate poll of the next Core records it THEN the
// steps an Update ends with run (the pfB-DNS snapshot handoff, the SPOA reload, the bouncer refresh): the new Core has no local
// Update to run them, and pfB-DNS would serve the previous snapshot until the next Update (issue #4519, M1).
func TestRecordingARetainedSuccessfulUpdateRunsThePostUpdateSteps(t *testing.T) {
	stateDir := scratchDir(t)
	st, err := settings.Open(stateDir, settings.Production())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Initialize(t.Context(), map[string]map[string]json.RawMessage{}); err != nil {
		t.Fatal(err)
	}
	f := newFakeUpdate(t)
	f.release()
	steps := 0
	sched, gate := newUpdates(f.path, "", "", stateDir, nil, st, newLaneSettings(st, t.Logf), t.Logf, nil, func() { steps++ })
	t.Cleanup(gate.Stop)

	writeUnsettledReceipt(t, filepath.Join(stateDir, "update.log")) // the retained worker's success, released after startup
	if _, err := updateMethods(stateDir, sched, gate)["GetUpdate"].call(t.Context(), []byte(`{}`)); err != nil {
		t.Fatalf("GetUpdate = %v, want the retained Update recorded and shown", err)
	}
	if steps != 1 {
		t.Errorf("the post-Update steps ran %d times after the retained success was recorded, want once", steps)
	}
}

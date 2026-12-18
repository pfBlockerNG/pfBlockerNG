package main

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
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

// WHEN a tick or a Start of the next Core records the retained result, and the steps an Update ends with still run THEN GetUpdate shows
// that Update running, and ended only once they are over: GetDNSStatus's snapshot depends on that order (issue #4850).
func TestGetUpdateShowsARetainedUpdateRunningUntilThePostUpdateStepsAreOver(t *testing.T) {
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
	steps := newStop()
	sched, gate := newUpdates(f.path, "", "", stateDir, nil, st, newLaneSettings(st, t.Logf), t.Logf, nil, steps.wait)
	t.Cleanup(gate.Stop)
	getUpdate := func() update.View {
		t.Helper()
		res, err := updateMethods(stateDir, sched, gate)["GetUpdate"].call(t.Context(), []byte(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		return res.(update.View)
	}

	writeUnsettledReceipt(t, filepath.Join(stateDir, "update.log"))
	recovered := make(chan error, 1)
	go func() { recovered <- sched.Recover() }()
	<-steps.reached
	during := getUpdate()
	close(steps.proceed)
	if err := <-recovered; err != nil {
		t.Fatal(err)
	}
	if !during.Running || during.Update == nil || during.Update.FinishedAt != nil {
		t.Errorf("during the steps GetUpdate = %+v (%+v), want the Update running", during, during.Update)
	}
	if after := getUpdate(); after.Running || after.Update == nil || after.Update.Result != "success" {
		t.Errorf("after the steps GetUpdate = %+v (%+v), want the Update ended in success", after, after.Update)
	}
}

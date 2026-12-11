package main

import (
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// WHEN this Core runs an Update to its end THEN the steps an Update ends with (the pfB-DNS snapshot handoff, the SPOA reload,
// the bouncer refresh) run once: recording its result runs them, and nothing else runs them again (issue #4519).
func TestAnUpdateThisCoreRunsRunsThePostUpdateStepsOnce(t *testing.T) {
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
	var steps atomic.Int32
	ran := make(chan struct{}, 4)
	sched, gate := newUpdates(f.path, "", "", stateDir, nil, st, newLaneSettings(st, t.Logf), t.Logf, nil, func() {
		steps.Add(1)
		ran <- struct{}{}
	})
	t.Cleanup(gate.Stop)

	if err := sched.Start("manual", "both", "none"); err != nil {
		t.Fatalf("Start = %v, want the Update admitted", err)
	}
	select {
	case <-ran:
	case <-time.After(30 * time.Second):
		t.Fatal("STUCK/ENVIRONMENT: the Update never ran its post-Update steps")
	}
	gate.Stop() // returns once the Update's done hook has returned: no later run of the steps can follow
	if n := steps.Load(); n != 1 {
		t.Errorf("the post-Update steps ran %d times for one Update, want once", n)
	}
}

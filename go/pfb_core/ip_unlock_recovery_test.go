package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/scheduler"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// recoveryRig is a scheduler and gate over a finished Update's unsettled receipt, with Core's IP unlocks woken by the gate as
// main wires them. refused gets a value when the gate refuses a try and the worker asks for its backoff, which never ends.
func recoveryRig(t *testing.T, recorded func()) (sched *scheduler.Scheduler, gate *update.Gate, getUpdate func() error, logPath string, h *ipHoles, tables *fakeTables, refused chan struct{}) {
	t.Helper()
	stateDir := scratchDir(t)
	st, err := settings.Open(stateDir, settings.Production())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Initialize(t.Context(), map[string]map[string]json.RawMessage{}); err != nil {
		t.Fatal(err)
	}
	sched, gate = newUpdates(newFakeUpdate(t).path, "", "", stateDir, nil, st, newLaneSettings(st, t.Logf), t.Logf, nil, recorded)
	t.Cleanup(gate.Stop)
	logPath = filepath.Join(stateDir, "update.log")
	writeUnsettledReceipt(t, logPath)
	tables = &fakeTables{}
	h, _ = newHoles(t, holeStore(t), gate, tables, t.TempDir())
	gate.Released = h.wake
	refused = make(chan struct{}, 16)
	h.after = func(time.Duration) <-chan time.Time { refused <- struct{}{}; return nil }
	getUpdate = func() error {
		_, err := updateMethods(stateDir, sched, gate)["GetUpdate"].call(t.Context(), []byte(`{}`))
		return err
	}
	return sched, gate, getUpdate, logPath, h, tables, refused
}

// refuseUnlock sends an unlock the gate must refuse because a recovery has the operation lock, and waits for that refusal.
func refuseUnlock(t *testing.T, h *ipHoles, tables *fakeTables, refused <-chan struct{}) {
	t.Helper()
	want := hole("192.0.2.1", "pfB_Abuse_v4", clockNow().Add(time.Hour))
	if queued, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{want}}); err != nil || !queued {
		t.Fatalf("set during a recovery = %v, %v; want it queued", queued, err)
	}
	select {
	case <-refused:
	case <-time.After(watchdog):
		t.Fatal("STUCK: the worker did not ask for its backoff")
	}
	if got := tables.did(); len(got) != 0 {
		t.Fatalf("the Outpost ran %q during the recovery, want nothing", got)
	}
}

// Scenario: an unlock the gate refuses while a GetUpdate poll records an ended Update is carried out when the poll is done
// (issue #4993).
//
// GIVEN a finished Update's receipt, and a poll whose recovery holds the operation lock in its record step
// WHEN the worker tries a queued unlock, is refused, and the recovery then ends
// THEN the unlock is carried out, though the worker's backoff never ends.
func TestAnIPUnlockRefusedDuringAPollsRecoveryIsCarriedOutWhenItEnds(t *testing.T) {
	useWallClock(t, time.Unix(time.Now().Unix(), 0))
	steps := newStop()
	_, _, getUpdate, _, h, tables, refused := recoveryRig(t, steps.wait)
	polled, done := make(chan error, 1), make(chan struct{})
	go func() { defer close(done); polled <- getUpdate() }()
	proceed := sync.OnceFunc(func() { close(steps.proceed) })
	t.Cleanup(func() { // a failed check still lets the poll end, before its folder goes
		proceed()
		select {
		case <-done:
		case <-time.After(watchdog):
			t.Error("STUCK: the poll did not end")
		}
	})
	select {
	case <-steps.reached:
	case err := <-polled:
		t.Fatalf("GetUpdate ended without recording the Update: %v", err)
	case <-time.After(watchdog):
		t.Fatal("STUCK: the poll did not reach its record step")
	}
	refuseUnlock(t, h, tables, refused)
	proceed()
	if err := <-polled; err != nil {
		t.Fatalf("GetUpdate = %v", err)
	}
	waitFor(t, func() bool { return slices.Equal(tables.did(), []string{"punch pfB_Abuse_v4 192.0.2.1"}) })
}

// Scenario: the same for a recovery that finds the receipt already recorded (issue #4993): it records nothing, and has held the
// lock all the same. The test takes the lock in the recovery's place while the unlock is refused, then lets the recovery run.
func TestAnIPUnlockRefusedBeforeARecoveryOfARecordedReceiptIsCarriedOutWhenItEnds(t *testing.T) {
	useWallClock(t, time.Unix(time.Now().Unix(), 0))
	sched, gate, _, logPath, h, tables, refused := recoveryRig(t, func() { t.Error("a recorded receipt was recorded again") })
	body := string(mustRead(t, logPath+".status"))
	if err := os.WriteFile(logPath+".status", []byte(strings.Replace(body, `"exitCode":0`, `"exitCode":0,"settled":true`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	lock, err := gate.Admit(logPath)
	if err != nil {
		t.Fatal(err)
	}
	refuseUnlock(t, h, tables, refused)
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	if err := sched.Recover(); err != nil {
		t.Fatalf("Recover = %v", err)
	}
	waitFor(t, func() bool { return slices.Equal(tables.did(), []string{"punch pfB_Abuse_v4 192.0.2.1"}) })
}

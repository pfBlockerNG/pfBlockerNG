package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// Review round 3 of #4702: the worker's own Hold waking it during a busy backoff, a punch list worked out from unlocks a flush
// still in flight changes, a put-back failure of an unlock the Set does not change, and a stop during a Set's jobs.

// Scenario: a Set the Outpost keeps finding busy is tried again only with the backoff, though the worker's own Hold, given
// back, wakes the worker (Gate.Released, as main wires it).
//
// GIVEN a gate whose release wakes Core's IP unlocks, and an Outpost that answers every punch busy
// WHEN the page unlocks 192.0.2.1 from pfB_Abuse_v4
// THEN the Outpost is asked once, and not again while the clock stands still
// WHEN the backoff's first wait ends
// THEN the Outpost is asked a second time.
func TestABusyIPUnlockIsTriedAgainOnlyAfterTheBackoff(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	clk := useWallClock(t, now)
	store := holeStore(t)
	var tries atomic.Int32
	tables := &fakeTables{fail: fmt.Errorf("the Outpost's punch: %w", errIPHoleBusy), seen: func(string, string, string) { tries.Add(1) }}
	gate := update.New(filepath.Join(t.TempDir(), "update.log"), nil, nil)
	t.Cleanup(gate.Stop)
	h, _ := newHoles(t, store, gate, tables, t.TempDir())
	gate.Released = h.wake

	if queued, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{hole("192.0.2.1", "pfB_Abuse_v4", now.Add(time.Hour))}}); err != nil || !queued {
		t.Fatalf("set = %v, %v; want it queued", queued, err)
	}
	time.Sleep(200 * time.Millisecond) // a spinning worker asks the Outpost again within microseconds
	if n := tries.Load(); n != 1 {
		t.Fatalf("the Outpost was asked %d times before the backoff's wait ended, want 1", n)
	}
	clk.set(now.Add(undoRetryMin))
	waitFor(t, func() bool { return tries.Load() >= 2 })
}

// Scenario: an Unlock sent while the flush of a Lock of the same address still runs is punched.
//
// GIVEN 192.0.2.1 unlocked from pfB_Abuse_v4, and an Outpost whose put-back has not ended
// WHEN the page locks 192.0.2.1, and unlocks it again before the put-back ends
// THEN once the put-back ends, the Outpost punches 192.0.2.1 again, and Core holds the unlock.
func TestAnUnlockSentWhileItsLockIsStillPuttingTheAddressBackIsPunched(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := holeStore(t)
	release, restoring := make(chan struct{}), make(chan struct{})
	tables := &fakeTables{seen: func(op, _, _ string) {
		if op == "restore" {
			close(restoring)
			<-release
		}
	}}
	h, _ := newHoles(t, store, nil, tables, t.TempDir())
	want := hole("192.0.2.1", "pfB_Abuse_v4", now.Add(time.Hour))
	if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{want}}); err != nil {
		t.Fatal(err)
	}
	h.answerWait = 20 * time.Millisecond

	if queued, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{}}); err != nil || !queued {
		t.Fatalf("the Lock = %v, %v; want it queued", queued, err)
	}
	<-restoring
	if queued, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{want}}); err != nil || !queued {
		t.Fatalf("the Unlock = %v, %v; want it queued", queued, err)
	}
	close(release)
	waitFor(t, func() bool { _, queued, _ := h.get(); return !queued })
	if got := tables.did(); !slices.Equal(got, []string{"punch pfB_Abuse_v4 192.0.2.1", "restore pfB_Abuse_v4 192.0.2.1",
		"punch pfB_Abuse_v4 192.0.2.1"}) {
		t.Errorf("the Outpost ran %q, want the address punched again after its put-back", got)
	}
	if got := storedHoles(t, store); !slices.Equal(got, []update.IPHole{want}) {
		t.Errorf("Core holds %v, want %v", got, want)
	}
}

// Scenario: the failed put-back of an expired unlock the Set does not change does not fail the Set; the ledger's undo retries
// it.
//
// GIVEN Core holding 192.0.2.1 unlocked from pfB_Abuse_v4 until now (its undo not run yet), and an Outpost failing every
// put-back
// WHEN the page unlocks 192.0.2.2
// THEN the Set succeeds, 192.0.2.2 is punched and held, and 192.0.2.1 stays held for its undo.
func TestAnExpiredUnlocksFailedPutBackDoesNotFailAnotherUnlock(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := holeStore(t)
	tables := &fakeTables{fail: errors.New("pfctl: Table does not exist."), failOn: "restore"}
	h, _ := newHoles(t, store, nil, tables, t.TempDir())
	expired, want := hole("192.0.2.1", "pfB_Abuse_v4", now), hole("192.0.2.2", "pfB_Abuse_v4", now.Add(time.Hour))
	if err := update.SetIPHoles(store, []update.IPHole{expired}); err != nil {
		t.Fatal(err)
	}

	if queued, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{want}}); err != nil || queued {
		t.Fatalf("set = %v, %v; want it carried out", queued, err)
	}
	if got := tables.did(); !slices.Equal(got, []string{"punch pfB_Abuse_v4 192.0.2.2"}) {
		t.Errorf("the Outpost ran %q", got)
	}
	if got := storedHoles(t, store); !slices.Equal(got, []update.IPHole{expired, want}) {
		t.Errorf("Core holds %v, want the expired unlock and the new one", got)
	}
}

// Scenario: a Core that stops during a Set's punches runs no further job, and keeps the Set for its next start.
//
// GIVEN an Outpost whose first punch has not ended
// WHEN the page unlocks 192.0.2.1, 192.0.2.2 and 192.0.2.3 from pfB_Abuse_v4, and Core stops before the punch ends
// THEN Core stops once that punch ends, having asked for no other, and keeps the Set
// WHEN Core starts again
// THEN the Outpost punches the other two addresses.
func TestACoreStoppedDuringASetsPunchesKeepsTheRestForItsNextStart(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := holeStore(t)
	release, punching := make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	tables := &fakeTables{seen: func(string, string, string) {
		if first.CompareAndSwap(false, true) {
			close(punching)
			<-release
		}
	}}
	pending := filepath.Join(t.TempDir(), "ip-unlocks.pending")
	h := newIPHoles(store, pending, t.Logf)
	h.job, h.answerWait = tables.job, 20*time.Millisecond
	l := newLedger(store, nil, map[string]func(tempAction) error{ipUnlockKind: h.undo}, t.Logf)
	h.temp = l
	ctx, cancel := context.WithCancel(context.Background())
	l.start(ctx)
	h.start(ctx)
	unlocks := []update.IPHole{hole("192.0.2.1", "pfB_Abuse_v4", now.Add(time.Hour)), hole("192.0.2.2", "pfB_Abuse_v4", now.Add(time.Hour)),
		hole("192.0.2.3", "pfB_Abuse_v4", now.Add(time.Hour))}

	if queued, err := h.set(ipUnlockRequest{Unlocks: unlocks}); err != nil || !queued {
		t.Fatalf("set = %v, %v; want it queued", queued, err)
	}
	<-punching
	cancel()
	close(release)
	closed := make(chan struct{})
	go func() { h.close(); l.close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(watchdog):
		t.Fatal("STUCK: Core did not stop")
	}
	if got := tables.did(); !slices.Equal(got, []string{"punch pfB_Abuse_v4 192.0.2.1"}) {
		t.Errorf("the stopping Core had the Outpost run %q", got)
	}
	if _, err := os.Stat(pending); err != nil {
		t.Fatalf("the Set is not kept: %v", err)
	}

	newHoles(t, store, nil, tables, filepath.Dir(pending))
	waitFor(t, func() bool {
		got := tables.did()
		return slices.Contains(got, "punch pfB_Abuse_v4 192.0.2.2") && slices.Contains(got, "punch pfB_Abuse_v4 192.0.2.3")
	})
}

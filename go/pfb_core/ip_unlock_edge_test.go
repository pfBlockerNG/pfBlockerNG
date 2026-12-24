package main

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link/linktest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// Scenario: an Unlock of an address whose earlier unlock of the same table has expired, its undo not run yet (an Update
// held the gate at the expiry), is punched: the address may be back in the table.
//
// GIVEN Core holding 192.0.2.1 unlocked from pfB_Abuse_v4 until now
// WHEN the page unlocks 192.0.2.1 from pfB_Abuse_v4 for an hour
// THEN the Outpost punches 192.0.2.1, and Core holds the new unlock alone.
func TestAnUnlockRenewingAnExpiredOneIsPunched(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := holeStore(t)
	tables := &fakeTables{}
	h := newIPHoles(store, filepath.Join(t.TempDir(), "ip-unlocks.pending"), t.Logf)
	h.job = tables.job
	expired, want := hole("192.0.2.1", "pfB_Abuse_v4", now), hole("192.0.2.1", "pfB_Abuse_v4", now.Add(time.Hour))
	if err := update.SetIPHoles(store, []update.IPHole{expired}); err != nil {
		t.Fatal(err)
	}

	if err := setWithTheCheck(t, h, store, ipUnlockRequest{Unlocks: []update.IPHole{want}}, func() {}); err != nil {
		t.Fatalf("set = %v, want it carried out", err)
	}
	if got := tables.did(); !slices.Equal(got, []string{"punch pfB_Abuse_v4 192.0.2.1"}) {
		t.Errorf("the Outpost ran %q, want 192.0.2.1 punched", got)
	}
	if got := storedHoles(t, store); !slices.Equal(got, []update.IPHole{want}) {
		t.Errorf("Core holds %v, want %v", got, want)
	}
}

// Scenario: an unlock sent again without its expiry is refused, also one Core holds: expires is required.
func TestSetTemporaryIPUnlocksRefusesAHeldUnlockWithoutItsExpiry(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	c, tables, _ := startIPUnlockCore(t)
	exp := strconv.FormatInt(now.Add(time.Hour).Unix(), 10)
	wantJSON(t, c.post("SetTemporaryIPUnlocks", `{"requestId":"i1","unlocks":[{"address":"192.0.2.1","table":"pfB_Abuse_v4","expires":`+exp+`}]}`),
		http.StatusOK, `{}`)

	wantError(t, c.post("SetTemporaryIPUnlocks", `{"requestId":"i2","unlocks":[{"address":"192.0.2.1","table":"pfB_Abuse_v4"}]}`),
		http.StatusBadRequest, codeInvalidArgument, "unlocks[0].expires")
	if got := tables.did(); !slices.Equal(got, []string{"punch pfB_Abuse_v4 192.0.2.1"}) {
		t.Errorf("the Outpost ran %q, want the unlock left as it is", got)
	}
}

// Scenario: Core's wait for an iphole job ends at its deadline, though the job, which Core never signals, still holds the
// output it was given open.
//
// GIVEN an Outpost whose iphole job does not end and keeps its output open
// WHEN Core asks it to punch 192.0.2.1 from pfB_Abuse_v4 with a short deadline
// THEN Core's call returns an error while the job still runs.
func TestAnIPHoleJobThatKeepsItsOutputOpenEndsAtTheDeadline(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	t.Cleanup(free)
	core := linktest.Outpost(t, func(_ link.Job, _ *net.UnixConn, _ []*os.File) link.Outcome {
		<-release
		return link.Outcome{}
	}, nil)
	old := ipHoleJobWait
	ipHoleJobWait = 200 * time.Millisecond
	t.Cleanup(func() { ipHoleJobWait = old })
	process.SetLink(core)
	t.Cleanup(func() { process.SetLink(nil) })

	done := make(chan error, 1)
	go func() { done <- ipHoleJob("punch", "pfB_Abuse_v4", "192.0.2.1") }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("the job's call succeeded, want the deadline's error")
		}
	case <-time.After(watchdog):
		t.Fatal("STUCK: Core still waits for the job's output after its deadline")
	}
}

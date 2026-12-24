package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// issue #4759: an Outpost that Core cannot reach changed nothing, as one that is busy, so the Set is kept and tried again. Each
// scenario ends with the Outpost there again, and every address punched or put back.

var (
	errAway    = fmt.Errorf("the Outpost's job: %w: dial unixpacket /run/jobs.sock: connect: no such file or directory", process.ErrUnreachable)
	unlockTime = time.Unix(1_900_000_000, 0)
)

// denyTables are the Deny tables of tablesStore that hold 192.0.2.1.
func denyTables() []string { return []string{"pfB_Abuse_v4", "pfB_Spam_v4", "pfB_Deny_Aggregated_v4"} }

// unlocksCore is the IP unlocks of one run of Core.
type unlocksCore struct {
	*ipHoles
	t     *testing.T
	log   syncBuffer
	armed chan struct{} // one for each Set kept for another try, once its wait runs
	stop  func()
}

func startUnlocksCore(t *testing.T, clk *wallClock, store *resources.Store, tables *fakeTables, dir string) *unlocksCore {
	t.Helper()
	c := &unlocksCore{t: t, armed: make(chan struct{}, 64)}
	c.ipHoles = newIPHoles(store, filepath.Join(dir, "ip-unlocks.pending"), func(f string, a ...any) { fmt.Fprintf(&c.log, f+"\n", a...) })
	c.job, c.answerWait = tables.job, watchdog // a Set is answered once its round ends, however slow the runner
	c.after = func(d time.Duration) <-chan time.Time {
		end := clk.After(d)
		c.armed <- struct{}{}
		return end
	}
	l := newLedger(store, nil, map[string]func(tempAction) error{ipUnlockKind: c.undo}, t.Logf)
	c.temp = l
	ctx, cancel := context.WithCancel(context.Background())
	l.start(ctx)
	c.start(ctx)
	c.stop = func() { cancel(); c.close(); l.close() }
	t.Cleanup(c.stop)
	return c
}

// kept waits until the worker keeps the Set for another try.
func (c *unlocksCore) kept() {
	c.t.Helper()
	waitClosedOrSent(c.t, c.armed, "Core does not try the Set again")
	if _, err := os.Stat(c.pending); err != nil {
		c.t.Fatalf("the Set is not kept: %v", err)
	}
}

// queue sends a Set and wants it queued.
func (c *unlocksCore) queue(unlocks ...update.IPHole) {
	c.t.Helper()
	if queued, err := c.set(ipUnlockRequest{Unlocks: unlocks}); err != nil || !queued {
		c.t.Fatalf("set = %v, %v; want it queued", queued, err)
	}
	c.kept()
}

func waitClosedOrSent(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(watchdog):
		t.Fatal(what)
	}
}

// waitRuns waits until the Outpost carried out n jobs.
func waitRuns(t *testing.T, tables *fakeTables, n int) {
	t.Helper()
	waitFor(t, func() bool { return len(tables.did()) >= n })
}

// endsAt moves the clock to the unlock's end and wants 192.0.2.1 put back into every Deny table, and nothing held.
func endsAt(t *testing.T, clk *wallClock, store *resources.Store, tables *fakeTables, at time.Time) {
	t.Helper()
	from := len(tables.did())
	clk.set(at)
	waitRuns(t, tables, from+3)
	waitFor(t, func() bool { return len(storedHoles(t, store)) == 0 })
	ran(t, tables, from, "restore", denyTables()...)
}

// GIVEN an unlock punched in one of its three tables, the next one busy, so the Set is queued
// WHEN the Outpost is away at the retry
// THEN the Set is kept, and the unlock held
// WHEN the Outpost is there again
// THEN every table is punched, and gets the address back at the unlock's end.
func TestAHalfPunchedUnlockOutlivesAnAwayOutpost(t *testing.T) {
	clk := useWallClock(t, unlockTime)
	store := tablesStore(t)
	tables := &fakeTables{}
	tables.seen = func(string, string, string) { // called under the lock that guards fail
		if len(tables.runs) == 1 && tables.fail == nil {
			tables.fail = errIPHoleBusy
		}
	}
	c := startUnlocksCore(t, clk, store, tables, t.TempDir())
	end := unlockTime.Add(time.Hour)
	c.queue(hole("192.0.2.1", "pfB_Abuse_v4", end))
	if got := tables.did(); len(got) != 1 {
		t.Fatalf("STUCK/ENVIRONMENT: the Outpost ran %q, want one punch before it was busy", got)
	}
	tables.mu.Lock()
	tables.seen, tables.fail = nil, errAway
	tables.mu.Unlock()
	clk.set(clk.Now().Add(undoRetryMax))
	c.kept()
	if got := storedHoles(t, store); len(got) != 1 {
		t.Errorf("Core holds %v while the Outpost is away, want the unlock", got)
	}
	tables.failWith(nil)
	clk.set(clk.Now().Add(undoRetryMax))
	waitRuns(t, tables, 4)
	ran(t, tables, 1, "punch", denyTables()...)
	endsAt(t, clk, store, tables, end)
}

// GIVEN a punched unlock whose undo failed at its end, as the Outpost is away
// WHEN the address is unlocked again, the Outpost still away
// THEN the Set is queued, and the unlock held
// WHEN the Outpost is there again
// THEN it punches the address, and puts it back at the second unlock's end.
func TestAnUnlockRenewedWhileTheOutpostIsAwayIsPutBackAtItsEnd(t *testing.T) {
	clk := useWallClock(t, unlockTime)
	store := tablesStore(t)
	tables := &fakeTables{}
	c := startUnlocksCore(t, clk, store, tables, t.TempDir())
	first, second := unlockTime.Add(time.Minute), unlockTime.Add(time.Hour)
	if queued, err := c.set(ipUnlockRequest{Unlocks: []update.IPHole{hole("192.0.2.1", "pfB_Abuse_v4", first)}}); err != nil || queued {
		t.Fatalf("set = %v, %v; want it carried out", queued, err)
	}
	undone := make(chan struct{}, 64)
	tables.mu.Lock()
	tables.seen, tables.fail = func(string, string, string) { undone <- struct{}{} }, errAway
	tables.mu.Unlock()
	clk.set(first)
	for range denyTables() {
		waitClosedOrSent(t, undone, "STUCK: the unlock's end asked too little of the Outpost")
	}
	tables.mu.Lock()
	tables.seen = nil
	tables.mu.Unlock()

	c.queue(hole("192.0.2.1", "pfB_Abuse_v4", second))
	tables.failWith(nil)
	clk.set(clk.Now().Add(undoRetryMax))
	waitRuns(t, tables, 6)
	ran(t, tables, 3, "punch", denyTables()...)
	endsAt(t, clk, store, tables, second)
}

// GIVEN a Core that stopped between two punches of an unlock
// WHEN it starts before its Outpost
// THEN it keeps the Set and the unlock
// WHEN the Outpost is there
// THEN every table is punched, and gets the address back at the unlock's end.
func TestACoreStoppedBetweenPunchesMayStartBeforeItsOutpost(t *testing.T) {
	clk := useWallClock(t, unlockTime)
	store, dir := tablesStore(t), t.TempDir()
	tables := &fakeTables{}
	punching, release := make(chan struct{}), make(chan struct{})
	tables.seen = func(string, string, string) { close(punching); <-release }
	c := startUnlocksCore(t, clk, store, tables, dir)
	end := unlockTime.Add(time.Hour)
	answer := make(chan bool, 1)
	go func() {
		queued, err := c.set(ipUnlockRequest{Unlocks: []update.IPHole{hole("192.0.2.1", "pfB_Abuse_v4", end)}})
		answer <- queued && err == nil
	}()
	waitClosed(t, punching, "the first punch did not start")
	c.ipHoles.stop()
	close(release)
	if !<-answer {
		t.Fatal("the Set of the stopping Core is not answered as queued")
	}
	c.stop()
	if got := tables.did(); len(got) != 1 {
		t.Fatalf("STUCK/ENVIRONMENT: the stopped Core had the Outpost run %q, want one punch", got)
	}

	tables.mu.Lock()
	tables.seen, tables.fail = nil, errAway
	tables.mu.Unlock()
	startUnlocksCore(t, clk, store, tables, dir).kept()
	if got := storedHoles(t, store); len(got) != 1 {
		t.Errorf("Core holds %v while the Outpost is away, want the unlock", got)
	}
	tables.failWith(nil)
	clk.set(clk.Now().Add(undoRetryMax))
	waitRuns(t, tables, 4)
	ran(t, tables, 1, "punch", denyTables()...)
	endsAt(t, clk, store, tables, end)
}

// GIVEN a Set answered as queued, the Outpost busy
// WHEN the Outpost is away at two retries, and at the start of the next Core
// THEN the Set is kept each time, and each Core logs the reason once
// WHEN the Outpost is there again
// THEN the Set is carried out, and the address put back at the unlock's end.
func TestAQueuedSetIsKeptWhileTheOutpostIsAway(t *testing.T) {
	clk := useWallClock(t, unlockTime)
	store, dir := tablesStore(t), t.TempDir()
	tables := &fakeTables{fail: errIPHoleBusy}
	end := unlockTime.Add(time.Hour)
	loggedOnce := func(c *unlocksCore) {
		t.Helper()
		if n := strings.Count(c.log.String(), "/run/jobs.sock"); n != 1 {
			t.Errorf("Core named the socket %d times, want once:\n%s", n, c.log.String())
		}
	}
	c := startUnlocksCore(t, clk, store, tables, dir)
	c.queue(hole("192.0.2.1", "pfB_Abuse_v4", end))
	tables.failWith(errAway)
	for range 2 {
		clk.set(clk.Now().Add(undoRetryMax))
		c.kept()
	}
	c.stop()
	loggedOnce(c)

	c = startUnlocksCore(t, clk, store, tables, dir)
	c.kept()
	clk.set(clk.Now().Add(undoRetryMax))
	c.kept()
	tables.failWith(nil)
	clk.set(clk.Now().Add(undoRetryMax))
	waitRuns(t, tables, 3)
	ran(t, tables, 0, "punch", denyTables()...)
	endsAt(t, clk, store, tables, end)
	loggedOnce(c)
}

// GIVEN a Set that an away Outpost made Core queue, which is carried out since
// WHEN an Update leaves its unlock nothing to lift, and the Outpost is away again as Core ends it
// THEN Core logs the reason again.
func TestASecondOutageIsLoggedAlsoWithoutAnotherSet(t *testing.T) {
	clk := useWallClock(t, unlockTime)
	store := tablesStore(t)
	tables := &fakeTables{fail: errAway}
	c := startUnlocksCore(t, clk, store, tables, t.TempDir())
	c.queue(hole("192.0.2.1", "pfB_Abuse_v4", unlockTime.Add(time.Hour)))
	tables.failWith(nil)
	clk.set(clk.Now().Add(undoRetryMax))
	waitFor(t, func() bool { _, queued, _ := c.get(); return !queued })
	tables.failWith(errAway)
	lapse(t, store)
	c.updated()
	waitClosedOrSent(t, c.armed, "Core does not try the end of the unlock again")
	c.stop() // the worker has ended, and logged
	if n := strings.Count(c.log.String(), "are kept until the Outpost can be reached"); n != 2 {
		t.Errorf("Core logged %d outages, want each of the two once:\n%s", n, c.log.String())
	}
}

// GIVEN a punched unlock
// WHEN the address is locked while the Outpost is away
// THEN the Lock is queued, and the unlock held
// WHEN the Outpost is there again
// THEN it puts the address back before the unlock's end.
func TestALockWhileTheOutpostIsAwayIsCarriedOutWhenItIsBack(t *testing.T) {
	clk := useWallClock(t, unlockTime)
	store := tablesStore(t)
	tables := &fakeTables{}
	c := startUnlocksCore(t, clk, store, tables, t.TempDir())
	held := hole("192.0.2.1", "pfB_Abuse_v4", unlockTime.Add(time.Hour))
	if queued, err := c.set(ipUnlockRequest{Unlocks: []update.IPHole{held}}); err != nil || queued {
		t.Fatalf("set = %v, %v; want it carried out", queued, err)
	}
	tables.failWith(errAway)
	c.queue()
	if got := storedHoles(t, store); !slices.Equal(got, []update.IPHole{held}) {
		t.Errorf("Core holds %v while the Outpost is away, want the unlock", got)
	}
	tables.failWith(nil)
	endsAt(t, clk, store, tables, clk.Now().Add(undoRetryMax))
}

// GIVEN an Outpost that restarts while it punches each table of an unlock (its jobs end as exit status 126)
// WHEN it is away for the put-back
// THEN the Set is kept, and the unlock held
// WHEN the Outpost is there again
// THEN every table is punched, and gets the address back at the unlock's end.
func TestAnUnlockWhosePunchesAndPutBackMissTheOutpostIsTriedAgain(t *testing.T) {
	clk := useWallClock(t, unlockTime)
	store := tablesStore(t)
	died := errors.New("the Outpost's job: exit status 126: the Outpost gave no outcome: EOF")
	tables := &fakeTables{}
	tables.seen = func(op, _, _ string) { // called under the lock that guards fail
		if tables.fail = died; op == "restore" {
			tables.fail = errAway
		}
	}
	c := startUnlocksCore(t, clk, store, tables, t.TempDir())
	end := unlockTime.Add(time.Hour)
	c.queue(hole("192.0.2.1", "pfB_Abuse_v4", end))
	if got := storedHoles(t, store); len(got) != 1 {
		t.Errorf("Core holds %v while the Outpost is away, want the unlock", got)
	}
	tables.mu.Lock()
	tables.seen, tables.fail = nil, nil
	tables.mu.Unlock()
	clk.set(clk.Now().Add(undoRetryMax))
	waitRuns(t, tables, 3)
	ran(t, tables, 0, "punch", denyTables()...)
	endsAt(t, clk, store, tables, end)
}

// GIVEN an Outpost on the inherited link (pfSense), whose punches of an unlock fail
// WHEN its put-back finds the feed-pass lock busy (exit status 75)
// THEN the Set fails and is not kept, as before the socket: only an Outpost Core cannot reach makes it wait.
func TestAFailedPunchWhosePutBackIsBusyIsNotQueued(t *testing.T) {
	clk := useWallClock(t, unlockTime)
	store := tablesStore(t)
	tables := &fakeTables{}
	tables.seen = func(op, _, _ string) { // called under the lock that guards fail
		if tables.fail = errors.New("the Outpost's job: exit status 1"); op == "restore" {
			tables.fail = errIPHoleBusy
		}
	}
	c := startUnlocksCore(t, clk, store, tables, t.TempDir())
	if queued, err := c.set(ipUnlockRequest{Unlocks: []update.IPHole{hole("192.0.2.1", "pfB_Abuse_v4", unlockTime.Add(time.Hour))}}); queued || err == nil {
		t.Fatalf("set = %v, %v; want it failed", queued, err)
	}
	if _, err := os.Stat(c.pending); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the failed Set is kept: %v", err)
	}
}

// GIVEN a punched unlock, and an Outpost that puts the address back into one table and is away for another
// WHEN the address is locked, and unlocked again before the Lock's retry
// THEN the Outpost punches the address again where it was put back, and every table gets it back at the unlock's end.
func TestAnUnlockAfterAHalfPutBackPunchesAgain(t *testing.T) {
	clk := useWallClock(t, unlockTime)
	store := tablesStore(t)
	tables := &fakeTables{}
	c := startUnlocksCore(t, clk, store, tables, t.TempDir())
	first := hole("192.0.2.1", "pfB_Abuse_v4", unlockTime.Add(time.Hour))
	if queued, err := c.set(ipUnlockRequest{Unlocks: []update.IPHole{first}}); err != nil || queued {
		t.Fatalf("set = %v, %v; want it carried out", queued, err)
	}
	tables.mu.Lock()
	tables.seen = func(op, table, _ string) { // called under the lock that guards fail
		tables.fail = nil
		if op == "restore" && table == "pfB_Spam_v4" {
			tables.fail = errAway
		}
	}
	tables.mu.Unlock()
	c.queue()
	ran(t, tables, 3, "restore", "pfB_Abuse_v4", "pfB_Deny_Aggregated_v4")

	tables.mu.Lock()
	tables.seen, tables.fail = nil, nil
	tables.mu.Unlock()
	end := unlockTime.Add(2 * time.Hour)
	if queued, err := c.set(ipUnlockRequest{Unlocks: []update.IPHole{hole("192.0.2.1", "pfB_Abuse_v4", end)}}); err != nil || queued {
		t.Fatalf("set = %v, %v; want it carried out", queued, err)
	}
	ran(t, tables, 5, "punch", denyTables()...)
	endsAt(t, clk, store, tables, end)
}

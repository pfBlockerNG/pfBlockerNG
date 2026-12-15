package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// The review of #4702 (round 1): Core keeps an unlock it may have punched, so its undo can put the address back; a queued Set
// is tried again only while the cause can pass; a Set that Core refuses keeps the queued one before it; the page gets an
// answer well within its own wait.

// Scenario: Core stores an unlock before the Outpost punches it, so a Core that stops between the two still puts it back.
//
// GIVEN 192.0.2.0/24 in pfB_Abuse_v4
// WHEN the page unlocks 192.0.2.1
// THEN ip-holes holds the unlock when the Outpost is asked to punch it.
func TestAnIPUnlockIsStoredBeforeTheOutpostPunchesIt(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := holeStore(t)
	tables := &fakeTables{}
	h, _ := newHoles(t, store, nil, tables, t.TempDir())
	want := hole("192.0.2.1", "pfB_Abuse_v4", now.Add(5*time.Minute))
	var stored bool
	tables.seen = func(op, _, _ string) {
		got, err := update.IPHoles(store)
		stored = op == "punch" && err == nil && slices.Equal(got, []update.IPHole{want})
	}
	if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{want}}); err != nil {
		t.Fatal(err)
	}
	if !stored {
		t.Error("the Outpost punched the table before Core stored the unlock")
	}
}

// Scenario: Core refuses an Unlock of an address its set for the table does not hold (#1470), before it keeps anything.
//
// GIVEN pfB_Abuse_v4's set 192.0.2.0/24
// WHEN the page unlocks 203.0.113.9 from pfB_Abuse_v4
// THEN Core refuses it, and holds no unlock, no ledger entry and no queued Set, and the Outpost is asked nothing.
func TestAnIPUnlockOfAnAddressNoSetHoldsIsRefusedBeforeAnythingIsKept(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := holeStore(t)
	tables := &fakeTables{}
	dir := t.TempDir()
	h, l := newHoles(t, store, nil, tables, dir)
	_, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{hole("203.0.113.9", "pfB_Abuse_v4", now.Add(time.Hour))}})
	if !errors.Is(err, errIPNotBlocked) {
		t.Fatalf("set = %v, want errIPNotBlocked", err)
	}
	if got := tables.did(); len(got) != 0 {
		t.Errorf("the Outpost ran %q", got)
	}
	if got := storedHoles(t, store); len(got) != 0 {
		t.Errorf("Core holds %v", got)
	}
	if got := ledgerHolds(t, l); len(got) != 0 {
		t.Errorf("the ledger holds %v", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "ip-unlocks.pending")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a Set is kept: %v", err)
	}
}

// Scenario: a punch whose failure leaves it unknown whether pf changed, and whose put-back fails too, stays held, so the
// unlock's undo puts the address back at its expiry.
//
// GIVEN an Outpost that fails every run
// WHEN the page unlocks 192.0.2.1 from pfB_Abuse_v4 for a minute
// THEN the Set fails and Core still holds the unlock
// WHEN the expiry comes and the Outpost works again
// THEN the address is put back and Core holds the unlock no more.
func TestAnIPUnlockWhosePunchAndPutBackFailStaysHeldUntilItsUndo(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	clk := useWallClock(t, now)
	store := holeStore(t)
	tables := &fakeTables{fail: errors.New("the Outpost's punch: signal: killed")}
	h, _ := newHoles(t, store, nil, tables, t.TempDir())
	want := hole("192.0.2.1", "pfB_Abuse_v4", now.Add(time.Minute))
	if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{want}}); err == nil {
		t.Fatal("set = nil, want the Outpost's failure")
	}
	if got := storedHoles(t, store); !slices.Equal(got, []update.IPHole{want}) {
		t.Fatalf("Core holds %v, want the unlock kept", got)
	}
	tables.failWith(nil)
	clk.set(now.Add(time.Minute))
	waitFor(t, func() bool { return slices.Equal(tables.did(), []string{"restore pfB_Abuse_v4 192.0.2.1"}) })
	waitFor(t, func() bool { return len(storedHoles(t, store)) == 0 })
}

// Scenario: a punch the Outpost refuses before it acts (exit status 2) is not held and nothing is put back.
func TestAnIPUnlockTheOutpostRefusesIsDroppedWithoutAPutBack(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := holeStore(t)
	tables := &fakeTables{fail: fmt.Errorf("the Outpost's punch: %w", errIPHoleRefused)}
	h, _ := newHoles(t, store, nil, tables, t.TempDir())
	if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{hole("192.0.2.1", "pfB_Abuse_v4", now.Add(time.Hour))}}); !errors.Is(err, errIPHoleRefused) {
		t.Fatalf("set = %v, want the refusal", err)
	}
	if got := storedHoles(t, store); len(got) != 0 {
		t.Errorf("Core holds %v after a refused punch", got)
	}
	if got := tables.did(); len(got) != 0 {
		t.Errorf("the Outpost ran %q", got)
	}
}

// Scenario: a queued Set whose retry fails for a cause that does not pass is not tried again.
//
// GIVEN the Outpost busy, so an Unlock of 192.0.2.1 is queued
// WHEN the retry comes and the Outpost refuses the punch
// THEN Core keeps the Set no more, and a later retry time asks nothing of the Outpost.
func TestAQueuedIPUnlockWhoseRetryFailsIsNotTriedAgain(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	clk := useWallClock(t, now)
	store := holeStore(t)
	tables := &fakeTables{fail: fmt.Errorf("the Outpost's punch: %w", errIPHoleBusy)}
	dir := t.TempDir()
	h, _ := newHoles(t, store, nil, tables, dir)
	tried := make(chan struct{}, 16)
	tables.seen = func(string, string, string) { tried <- struct{}{} }
	if queued, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{hole("192.0.2.1", "pfB_Abuse_v4", now.Add(time.Hour))}}); err != nil || !queued {
		t.Fatalf("set = %v, %v; want it queued", queued, err)
	}
	<-tried
	tables.failWith(fmt.Errorf("the Outpost's punch: %w", errIPHoleRefused))
	clk.set(now.Add(undoRetryMin))
	select {
	case <-tried:
	case <-time.After(watchdog):
		t.Fatal("STUCK: the retry asked nothing of the Outpost")
	}
	waitFor(t, func() bool {
		_, err := os.Stat(filepath.Join(dir, "ip-unlocks.pending"))
		return errors.Is(err, os.ErrNotExist)
	})
	clk.set(now.Add(time.Hour))
	select {
	case <-tried:
		t.Error("the failed Set was tried again")
	case <-time.After(50 * time.Millisecond):
	}
}

// Scenario: a Set Core refuses keeps the queued Set before it.
//
// GIVEN 192.0.2.1 unlocked, then a Lock of it queued behind a running Update
// WHEN the page unlocks 203.0.113.9, which no set holds
// THEN Core refuses it, and the queued Lock is still what Core carries out once the Update has ended.
func TestASetCoreRefusesKeepsTheQueuedSetBeforeIt(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := holeStore(t)
	tables := &fakeTables{}
	if err := update.SetIPHoles(store, []update.IPHole{hole("192.0.2.1", "pfB_Abuse_v4", now.Add(time.Hour))}); err != nil {
		t.Fatal(err)
	}
	gate, end := runningUpdate(t)
	h, _ := newHoles(t, store, gate, tables, t.TempDir())
	if queued, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{}}); err != nil || !queued {
		t.Fatalf("Lock = %v, %v; want it queued", queued, err)
	}
	refused := ipUnlockRequest{Unlocks: []update.IPHole{hole("203.0.113.9", "pfB_Abuse_v4", now.Add(time.Hour))}}
	if _, err := h.set(refused); !errors.Is(err, errIPNotBlocked) {
		t.Fatalf("set = %v, want errIPNotBlocked", err)
	}
	if got, queued, err := h.get(); err != nil || !queued || len(got) != 0 {
		t.Errorf("get = %v, %v, %v; want the queued Lock", got, queued, err)
	}
	end()
	waitFor(t, func() bool { return gate.Hold(func() error { return nil }) == nil })
	h.wake()
	waitFor(t, func() bool { return slices.Equal(tables.did(), []string{"restore pfB_Abuse_v4 192.0.2.1"}) })
	waitFor(t, func() bool { return len(storedHoles(t, store)) == 0 })
}

// Scenario: Core's IP unlocks stop when Core closes them, though a Set is queued and the context Core started them with lives.
func TestClosingCoresIPUnlocksEndsAQueuedRetry(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := holeStore(t)
	tables := &fakeTables{fail: fmt.Errorf("the Outpost's punch: %w", errIPHoleBusy)}
	h := newIPHoles(store, filepath.Join(t.TempDir(), "ip-unlocks.pending"), t.Logf)
	h.job = tables.job
	h.temp = newLedger(store, nil, map[string]func(tempAction) error{ipUnlockKind: h.undo}, t.Logf)
	h.start(context.Background())
	if queued, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{hole("192.0.2.1", "pfB_Abuse_v4", now.Add(time.Hour))}}); err != nil || !queued {
		t.Fatalf("set = %v, %v; want it queued", queued, err)
	}
	closed := make(chan struct{})
	go func() { h.close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(watchdog):
		t.Fatal("STUCK: close waited for the queued retry")
	}
}

// Scenario: a Set whose Outpost job outlasts the page's wait is answered as queued, and Core still carries it out.
//
// GIVEN an Outpost whose punch has not ended when Core's answer is due
// WHEN the page unlocks 192.0.2.1
// THEN Core answers that the Unlock is queued, and once the punch ends Core holds the unlock and nothing is queued.
func TestASetWhoseJobOutlastsTheAnswerIsQueuedAndCarriedOut(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := holeStore(t)
	release := make(chan struct{})
	tables := &fakeTables{seen: func(string, string, string) { <-release }}
	h, _ := newHoles(t, store, nil, tables, t.TempDir())
	free := sync.OnceFunc(func() { close(release) })
	t.Cleanup(free) // before the worker is closed: a failed check still lets the job end
	h.answerWait = 20 * time.Millisecond
	want := hole("192.0.2.1", "pfB_Abuse_v4", now.Add(time.Hour))
	if queued, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{want}}); err != nil || !queued {
		t.Fatalf("set = %v, %v; want it queued", queued, err)
	}
	free()
	waitFor(t, func() bool { return slices.Equal(tables.did(), []string{"punch pfB_Abuse_v4 192.0.2.1"}) })
	waitFor(t, func() bool { _, queued, _ := h.get(); return !queued })
	if got := storedHoles(t, store); !slices.Equal(got, []update.IPHole{want}) {
		t.Errorf("Core holds %v, want %v", got, want)
	}
}

// Scenario: an unlock whose feed drops the address before its expiry puts nothing back at the expiry.
func TestAnIPUnlockWhoseFeedDroppedTheAddressPutsNothingBackAtItsExpiry(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	clk := useWallClock(t, now)
	store := holeStore(t)
	tables := &fakeTables{}
	h, l := newHoles(t, store, nil, tables, t.TempDir())
	exp := now.Add(time.Minute)
	if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{hole("192.0.2.9", "pfB_Abuse_v4", exp)}}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Publish("ip-set/Abuse/ipv4", []string{"192.0.2.0/29"}, map[string]any{"action": "deny"}); err != nil {
		t.Fatal(err)
	}
	clk.set(exp)
	waitFor(t, func() bool { return len(storedHoles(t, store)) == 0 && len(ledgerHolds(t, l)) == 0 })
	if got := tables.did(); !slices.Equal(got, []string{"punch pfB_Abuse_v4 192.0.2.9"}) {
		t.Errorf("the Outpost ran %q, want the punch alone", got)
	}
}

// Scenario: a queued exemption still ends its unlock without a put-back when a later Set replaces the queued one.
func TestAQueuedExemptionOutlivesALaterSet(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := holeStore(t)
	tables := &fakeTables{}
	exp := now.Add(time.Hour)
	if err := update.SetIPHoles(store, []update.IPHole{hole("192.0.2.1", "pfB_Abuse_v4", exp), hole("192.0.2.2", "pfB_Abuse_v4", exp)}); err != nil {
		t.Fatal(err)
	}
	gate, end := runningUpdate(t)
	h, _ := newHoles(t, store, gate, tables, t.TempDir())
	if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{hole("192.0.2.2", "pfB_Abuse_v4", exp)}, Exempt: []string{"192.0.2.1"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{}}); err != nil {
		t.Fatal(err)
	}
	end()
	waitFor(t, func() bool { return gate.Hold(func() error { return nil }) == nil })
	h.wake()
	waitFor(t, func() bool { return len(storedHoles(t, store)) == 0 })
	if got := tables.did(); !slices.Equal(got, []string{"restore pfB_Abuse_v4 192.0.2.2"}) {
		t.Errorf("the Outpost ran %q, want 192.0.2.2 alone put back", got)
	}
}

// Scenario: Core's API strips the whitespace around an address and a table, and refuses an expiry already past.
func TestSetTemporaryIPUnlocksStripsWhitespaceAndRefusesAPastExpiry(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	c, tables, _ := startIPUnlockCore(t)
	exp := strconv.FormatInt(now.Add(time.Hour).Unix(), 10)
	wantError(t, c.post("SetTemporaryIPUnlocks", `{"requestId":"i0","unlocks":[{"address":"192.0.2.1","table":"pfB_Abuse_v4","expires":`+
		strconv.FormatInt(now.Unix(), 10)+`}]}`), http.StatusBadRequest, codeInvalidArgument, "unlocks[0].expires")
	wantJSON(t, c.post("SetTemporaryIPUnlocks", `{"requestId":"i1","unlocks":[{"address":" 192.0.2.1\n","table":"\tpfB_Abuse_v4 ","expires":`+exp+`}]}`),
		http.StatusOK, `{}`)
	if got := tables.did(); !slices.Equal(got, []string{"punch pfB_Abuse_v4 192.0.2.1"}) {
		t.Errorf("the Outpost ran %q", got)
	}
}

// Scenario: Core carries out a Set queued behind an Update as soon as the Update ends, with no wait of its clock.
func TestSetTemporaryIPUnlocksQueuedBehindAnUpdateIsCarriedOutWhenItEnds(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now) // no wait of this clock ever ends: only the Update's end can wake the retry
	c, tables, f := startIPUnlockCore(t)
	exp := strconv.FormatInt(now.Add(time.Hour).Unix(), 10)
	wantJSON(t, c.post("StartUpdate", `{"requestId":"u1","trigger":"manual"}`), http.StatusOK, `{}`)
	wantJSON(t, c.post("SetTemporaryIPUnlocks", `{"requestId":"i1","unlocks":[{"address":"192.0.2.1","table":"pfB_Abuse_v4","expires":`+exp+`}]}`),
		http.StatusOK, `{"queued":true}`)
	f.release()
	c.waitFinished("manual")
	waitFor(t, func() bool { return slices.Equal(tables.did(), []string{"punch pfB_Abuse_v4 192.0.2.1"}) })
}

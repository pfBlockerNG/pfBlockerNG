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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// issue #1508 (owner, 2026-12-14, and its amendment): Core is the only writer of temporary IP unlocks. An Unlock, a Lock and
// an expiry go through Core under the gate Updates take: Core records the unlock in its ledger first, then has the Outpost
// change the live pf table and the alias file together (its iphole job), then stores the unlock in ip-holes, which every
// Update builds from. A Set sent while an Update runs is kept in a file and carried out once the Update has ended. At its
// expiry the ledger's undo has the Outpost put the address back, only if a feed still lists it.

// fakeTables is the Outpost's iphole job: each run it was asked for, in order. While fail is set, every run fails with it,
// or only each run of failOn when that is set.
type fakeTables struct {
	mu     sync.Mutex
	runs   []string
	fail   error
	failOn string
	seen   func(op, table, address string) // called before each run; nil: none
}

func (f *fakeTables) job(op, table, address string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.seen != nil {
		f.seen(op, table, address)
	}
	if f.fail != nil && (f.failOn == "" || f.failOn == op) {
		return f.fail
	}
	f.runs = append(f.runs, op+" "+table+" "+address)
	return nil
}

func (f *fakeTables) did() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.runs)
}

func (f *fakeTables) failWith(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail = err
}

// holeStore is a store whose pfB_Abuse_v4 set holds 192.0.2.0/24 and whose pfB_Spam_v4 set was built with 198.51.100.7 left
// out (its metadata names it), as an Update builds them.
func holeStore(t *testing.T) *resources.Store {
	t.Helper()
	store := resources.Open(t.TempDir())
	if _, err := store.Publish("ip-set/Abuse/ipv4", []string{"192.0.2.0/24"}, map[string]any{"action": "deny"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Publish("ip-set/Spam/ipv4", []string{"198.51.100.0/30", "198.51.100.4/31", "198.51.100.6"},
		map[string]any{"action": "deny", "unlocked": []string{"198.51.100.7"}}); err != nil {
		t.Fatal(err)
	}
	return store
}

// newHoles is Core's IP unlocks over store with gate (nil: no Updates), the Outpost's job tables, its pending file in dir,
// started with its ledger until the test ends.
func newHoles(t *testing.T, store *resources.Store, gate *update.Gate, tables *fakeTables, dir string) (*ipHoles, *ledger) {
	t.Helper()
	h := newIPHoles(store, filepath.Join(dir, "ip-unlocks.pending"), t.Logf)
	h.job, h.answerWait = tables.job, watchdog // a Set is answered once its round ends, however slow the runner
	l := newLedger(store, gate, map[string]func(tempAction) error{ipUnlockKind: h.undo}, t.Logf)
	h.temp = l
	ctx, cancel := context.WithCancel(context.Background())
	l.start(ctx)
	h.start(ctx)
	t.Cleanup(func() { cancel(); h.close(); l.close() })
	return h, l
}

func storedHoles(t *testing.T, store *resources.Store) []update.IPHole {
	t.Helper()
	got, err := update.IPHoles(store)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func hole(address, table string, expires time.Time) update.IPHole {
	return update.IPHole{Address: address, Table: table, Expires: expires.Unix()}
}

// runningUpdate is a gate whose Update runs until the returned func ends it.
func runningUpdate(t *testing.T) (*update.Gate, func()) {
	t.Helper()
	release, running := make(chan struct{}), make(chan struct{})
	var once sync.Once
	gate := update.New(filepath.Join(t.TempDir(), "update.log"), func(context.Context, update.Request, *os.File) (update.Result, error) {
		close(running)
		<-release
		return update.Result{}, nil
	}, nil)
	end := func() { once.Do(func() { close(release) }) }
	t.Cleanup(func() { end(); gate.Stop() })
	if err := gate.Start(update.Request{}, nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-running:
	case <-time.After(watchdog):
		t.Fatalf("STUCK: the Update did not start within the %v watchdog", watchdog)
	}
	return gate, end
}

// Scenario: an Unlock is recorded in the ledger before the Outpost punches the table, and is then held.
//
// GIVEN 192.0.2.0/24 in pfB_Abuse_v4
// WHEN the page unlocks 192.0.2.1 from pfB_Abuse_v4 for 5 minutes
// THEN the ledger holds the unlock when the Outpost is asked to punch it, the punch runs once, and Core holds the unlock.
func TestAnIPUnlockIsRecordedThenPunchedThenHeld(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := holeStore(t)
	tables := &fakeTables{}
	h, l := newHoles(t, store, nil, tables, t.TempDir())
	want := hole("192.0.2.1", "pfB_Abuse_v4", now.Add(5*time.Minute))
	var recorded bool
	tables.seen = func(string, string, string) {
		held, err := l.read()
		recorded = err == nil && slices.Contains(held, tempAction{Kind: ipUnlockKind, Target: want.Address, Scope: want.Table, Expires: want.Expires})
	}

	if queued, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{want}}); err != nil || queued {
		t.Fatalf("set = %v, %v; want it carried out", queued, err)
	}
	if !recorded {
		t.Error("the Outpost punched the table before the ledger held the unlock")
	}
	if got := tables.did(); !slices.Equal(got, []string{"punch pfB_Abuse_v4 192.0.2.1"}) {
		t.Errorf("the Outpost ran %q, want one punch", got)
	}
	if got := storedHoles(t, store); !slices.Equal(got, []update.IPHole{want}) {
		t.Errorf("Core holds %v, want %v", got, want)
	}
}

// Scenario: a Lock puts an address back only where a feed still lists it.
//
// GIVEN 192.0.2.1 and 192.0.2.9 unlocked from pfB_Abuse_v4 and 198.51.100.7 from pfB_Spam_v4 (its set was built with it left
// out), and then pfB_Abuse_v4's set rebuilt as 192.0.2.0/29 (no feed lists 192.0.2.9 any more)
// WHEN the page locks all three
// THEN the Outpost puts back 192.0.2.1 and 198.51.100.7, adds nothing for 192.0.2.9, and Core holds no unlock.
func TestALockPutsBackOnlyAnAddressAFeedStillLists(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := holeStore(t)
	tables := &fakeTables{}
	h, _ := newHoles(t, store, nil, tables, t.TempDir())
	exp := now.Add(time.Hour)
	unlocks := []update.IPHole{hole("192.0.2.1", "pfB_Abuse_v4", exp), hole("198.51.100.7", "pfB_Spam_v4", exp), hole("192.0.2.9", "pfB_Abuse_v4", exp)}
	if _, err := h.set(ipUnlockRequest{Unlocks: unlocks}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Publish("ip-set/Abuse/ipv4", []string{"192.0.2.0/29"}, map[string]any{"action": "deny"}); err != nil {
		t.Fatal(err)
	}

	if queued, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{}}); err != nil || queued {
		t.Fatalf("set = %v, %v; want it carried out", queued, err)
	}
	if got := tables.did()[3:]; !slices.Equal(got, []string{"restore pfB_Abuse_v4 192.0.2.1", "restore pfB_Spam_v4 198.51.100.7"}) {
		t.Errorf("the Lock had the Outpost run %q", got)
	}
	if got := storedHoles(t, store); len(got) != 0 {
		t.Errorf("after the Lock Core holds %v", got)
	}
}

// Scenario: the end of an unlock that a suppression or a permit now covers leaves the address out.
func TestAnExemptIPUnlockEndsWithoutPuttingTheAddressBack(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := holeStore(t)
	tables := &fakeTables{}
	h, _ := newHoles(t, store, nil, tables, t.TempDir())
	if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{hole("192.0.2.1", "pfB_Abuse_v4", now.Add(time.Hour))}}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{}, Exempt: []string{"192.0.2.1"}}); err != nil {
		t.Fatal(err)
	}
	if got := tables.did(); !slices.Equal(got, []string{"punch pfB_Abuse_v4 192.0.2.1"}) {
		t.Errorf("the Outpost ran %q, want the punch alone", got)
	}
	if got := storedHoles(t, store); len(got) != 0 {
		t.Errorf("Core still holds %v", got)
	}
}

// Scenario: an Unlock the Outpost cannot carry out is put back at once, is then not held, and is not tried again.
func TestAnIPUnlockTheOutpostCannotPunchIsNotHeld(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	clk := useWallClock(t, now)
	store := holeStore(t)
	tables := &fakeTables{fail: errors.New("pfctl: table does not exist"), failOn: "punch"}
	dir := t.TempDir()
	h, _ := newHoles(t, store, nil, tables, dir)
	if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{hole("192.0.2.1", "pfB_Abuse_v4", now.Add(time.Hour))}}); err == nil {
		t.Fatal("set = nil, want the Outpost's failure")
	}
	if got := storedHoles(t, store); len(got) != 0 {
		t.Errorf("Core holds %v after a failed punch", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "ip-unlocks.pending")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the request is still kept (%v), so it would be tried again", err)
	}
	if got := tables.did(); !slices.Equal(got, []string{"restore pfB_Abuse_v4 192.0.2.1"}) {
		t.Errorf("after the failed punch the Outpost ran %q, want the address put back", got)
	}
	tables.failWith(nil)
	clk.set(now.Add(undoRetryMax))
	if got := tables.did(); len(got) != 1 {
		t.Errorf("the failed Unlock was tried again: %q", got)
	}
}

// Scenario: an Unlock sent while an Update runs is kept, answered as queued, and carried out once the Update has ended.
//
// GIVEN an Update running
// WHEN the page unlocks 192.0.2.1 from pfB_Abuse_v4
// THEN Core answers that the Unlock is queued, Get gives it back as queued, and the Outpost has not been asked yet
// WHEN the Update ends and its end wakes Core, the clock unmoved
// THEN the Outpost punches the table and Core holds the unlock.
func TestAnIPUnlockSentWhileAnUpdateRunsIsQueuedAndCarriedOutAfterIt(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := holeStore(t)
	tables := &fakeTables{}
	gate, end := runningUpdate(t)
	h, _ := newHoles(t, store, gate, tables, t.TempDir())
	want := hole("192.0.2.1", "pfB_Abuse_v4", now.Add(time.Hour))

	if queued, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{want}}); err != nil || !queued {
		t.Fatalf("set = %v, %v; want it queued", queued, err)
	}
	if got, queued, err := h.get(); err != nil || !queued || !slices.Equal(got, []update.IPHole{want}) {
		t.Errorf("get = %v, %v, %v; want the queued unlock", got, queued, err)
	}
	if got := tables.did(); len(got) != 0 {
		t.Errorf("the Outpost ran %q while the Update ran", got)
	}

	end()
	waitFor(t, func() bool { return gate.Hold(func() error { return nil }) == nil })
	h.wake()
	waitFor(t, func() bool { return slices.Equal(tables.did(), []string{"punch pfB_Abuse_v4 192.0.2.1"}) })
	waitFor(t, func() bool { return slices.Equal(storedHoles(t, store), []update.IPHole{want}) })
	waitFor(t, func() bool { _, queued, _ := h.get(); return !queued }) // the worker drops the pending file after the job
}

// Scenario: an Unlock the Outpost cannot carry out yet, because another pass holds the feed-pass lock, is queued and tried
// again, as one sent while an Update runs.
//
// GIVEN the Outpost's iphole job answering that another pass holds the feed-pass lock
// WHEN the page unlocks 192.0.2.1 from pfB_Abuse_v4
// THEN Core answers that the Unlock is queued
// WHEN the lock is free and Core tries again
// THEN the Outpost punches the table and Core holds the unlock.
func TestAnIPUnlockTheOutpostFindsBusyIsQueuedAndTriedAgain(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	clk := useWallClock(t, now)
	store := holeStore(t)
	tables := &fakeTables{fail: fmt.Errorf("the Outpost's punch: %w", errIPHoleBusy)}
	h, _ := newHoles(t, store, nil, tables, t.TempDir())
	want := hole("192.0.2.1", "pfB_Abuse_v4", now.Add(time.Hour))

	if queued, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{want}}); err != nil || !queued {
		t.Fatalf("set = %v, %v; want it queued", queued, err)
	}
	tables.failWith(nil)
	clk.set(now.Add(undoRetryMin))
	waitFor(t, func() bool { return slices.Equal(tables.did(), []string{"punch pfB_Abuse_v4 192.0.2.1"}) })
	waitFor(t, func() bool { return slices.Equal(storedHoles(t, store), []update.IPHole{want}) })
}

// Scenario: a queued Unlock survives a Core restart.
func TestAQueuedIPUnlockSurvivesARestart(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	clk := useWallClock(t, now)
	store := holeStore(t)
	dir := t.TempDir()
	gate, end := runningUpdate(t)
	first := &fakeTables{}
	h := newIPHoles(store, filepath.Join(dir, "ip-unlocks.pending"), t.Logf)
	h.job = first.job
	h.temp = newLedger(store, gate, nil, t.Logf)
	ctx, cancel := context.WithCancel(context.Background())
	h.start(ctx)
	want := hole("192.0.2.1", "pfB_Abuse_v4", now.Add(time.Hour))
	if queued, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{want}}); err != nil || !queued {
		t.Fatalf("set = %v, %v; want it queued", queued, err)
	}
	cancel()
	h.close()
	end()
	waitFor(t, func() bool { return gate.Hold(func() error { return nil }) == nil })

	tables := &fakeTables{}
	newHoles(t, store, gate, tables, dir)
	clk.set(now.Add(undoRetryMin))
	waitFor(t, func() bool { return slices.Equal(tables.did(), []string{"punch pfB_Abuse_v4 192.0.2.1"}) })
	waitFor(t, func() bool { return slices.Equal(storedHoles(t, store), []update.IPHole{want}) })
	if got := first.did(); len(got) != 0 {
		t.Errorf("the stopped Core ran %q", got)
	}
}

// Scenario: an undo that fails stays in the ledger and is retried until the address is back.
//
// GIVEN 192.0.2.1 unlocked from pfB_Abuse_v4 for 30 s
// WHEN the expiry comes and the Outpost cannot put the address back
// THEN Core still holds the unlock
// WHEN the retry comes and the Outpost succeeds
// THEN the address is back and Core holds neither the unlock nor its ledger entry.
func TestAnIPUnlockWhoseUndoFailsIsRetried(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	clk := useWallClock(t, now)
	store := holeStore(t)
	tables := &fakeTables{}
	h, l := newHoles(t, store, nil, tables, t.TempDir())
	exp := now.Add(30 * time.Second)
	if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{hole("192.0.2.1", "pfB_Abuse_v4", exp)}}); err != nil {
		t.Fatal(err)
	}
	if got := tables.did(); !slices.Equal(got, []string{"punch pfB_Abuse_v4 192.0.2.1"}) {
		t.Fatalf("the Set asked the Outpost for %v, want the punch", got)
	}
	tried := make(chan struct{}, 8)
	tables.mu.Lock()
	tables.fail = errors.New("pfctl: refused")
	tables.seen = func(string, string, string) { tried <- struct{}{} }
	tables.mu.Unlock()

	clk.set(exp)
	select {
	case <-tried:
	case <-time.After(watchdog):
		t.Fatal("STUCK: the expiry asked nothing of the Outpost")
	}
	if got := storedHoles(t, store); len(got) != 1 {
		t.Errorf("after the failed undo Core holds %v, want the unlock kept", got)
	}
	tables.failWith(nil)
	retryAt := exp.Add(undoRetryMin)
	waitFor(t, func() bool { return clk.waitsFor(retryAt) }) // the retry is armed (#4766)
	clk.set(retryAt)
	waitFor(t, func() bool { return slices.Contains(tables.did(), "restore pfB_Abuse_v4 192.0.2.1") })
	waitFor(t, func() bool { return len(storedHoles(t, store)) == 0 && len(ledgerHolds(t, l)) == 0 })
}

// Scenario: an Unlock sent again with a later expiry keeps the hole until the later expiry.
func TestAnIPUnlockSentAgainEndsAtItsLaterExpiry(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	clk := useWallClock(t, now)
	store := holeStore(t)
	tables := &fakeTables{}
	h, l := newHoles(t, store, nil, tables, t.TempDir())
	first, later := now.Add(time.Minute), now.Add(5*time.Minute)
	if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{hole("192.0.2.1", "pfB_Abuse_v4", first)}}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{hole("192.0.2.1", "pfB_Abuse_v4", later)}}); err != nil {
		t.Fatal(err)
	}
	clk.set(first)
	waitFor(t, func() bool { return len(ledgerHolds(t, l)) == 1 }) // the first entry's undo found nothing of its own
	if got := tables.did(); !slices.Equal(got, []string{"punch pfB_Abuse_v4 192.0.2.1"}) {
		t.Errorf("at the first expiry the Outpost ran %q, want the one punch", got)
	}
	clk.set(later)
	waitFor(t, func() bool { return slices.Contains(tables.did(), "restore pfB_Abuse_v4 192.0.2.1") })
	waitFor(t, func() bool { return len(storedHoles(t, store)) == 0 })
}

// startIPUnlockCore is Core with Updates and a store holding pfB_Abuse_v4 and _v6, its iphole job tables and its Update program,
// until the test ends.
func startIPUnlockCore(t *testing.T) (*runningCore, *fakeTables, *fakeUpdate) {
	t.Helper()
	holdQuarters(t)
	tables := &fakeTables{}
	old := ipHoleJob
	ipHoleJob = tables.job
	t.Cleanup(func() { ipHoleJob = old }) // after Core stops: cleanups run last first
	f := newFakeUpdate(t)
	dir := scratchDir(t)
	storeDir := filepath.Join(dir, "store")
	if err := os.Mkdir(storeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	store := resources.Open(storeDir)
	for id, rows := range map[string][]string{"ip-set/Abuse/ipv4": {"192.0.2.0/24"}, "ip-set/Abuse/ipv6": {"2001:db8::/64"}} {
		if _, err := store.Publish(id, rows, nil); err != nil {
			t.Fatal(err)
		}
	}
	return startCore(t, dir, "--update-cmd", f.path, "--resource-dir", storeDir), tables, f
}

// Scenario: the API holds an Unlock, gives it back, and ends it at its own expiry through the ledger.
//
// GIVEN Core with Updates and a store
// WHEN the page unlocks 192.0.2.1 from pfB_Abuse_v4 for 30 s, written as pf would not log it
// THEN Core answers, gives the unlock back with the address as pf logs it, and the Outpost punched it
// WHEN the clock reaches the expiry
// THEN the Outpost puts the address back and Core holds no unlock.
func TestSetTemporaryIPUnlocksHoldsAnUnlockUntilItsExpiry(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	clk := useWallClock(t, now)
	c, tables, _ := startIPUnlockCore(t)
	wantJSON(t, c.post("GetTemporaryIPUnlocks", `{}`), http.StatusOK, `{"unlocks":[]}`)
	exp := strconv.FormatInt(now.Add(30*time.Second).Unix(), 10)
	wantJSON(t, c.post("SetTemporaryIPUnlocks", `{"requestId":"i1","unlocks":[{"address":"2001:DB8:0::1","table":"pfB_Abuse_v6","expires":`+exp+`}]}`),
		http.StatusOK, `{}`)
	wantJSON(t, c.post("GetTemporaryIPUnlocks", `{}`), http.StatusOK, `{"unlocks":[{"address":"2001:db8::1","table":"pfB_Abuse_v6","expires":`+exp+`}]}`)
	if got := tables.did(); !slices.Equal(got, []string{"punch pfB_Abuse_v6 2001:db8::1"}) {
		t.Errorf("the Outpost ran %q", got)
	}

	clk.set(now.Add(30 * time.Second))
	waitFor(t, func() bool { return slices.Contains(tables.did(), "restore pfB_Abuse_v6 2001:db8::1") })
	waitFor(t, func() bool {
		got := c.post("GetTemporaryIPUnlocks", `{}`)
		return got.status == http.StatusOK && strings.TrimSpace(string(got.body)) == `{"unlocks":[]}`
	})
}

// Scenario: an unlock that is not one is refused and changes nothing.
func TestSetTemporaryIPUnlocksRefusesWhatIsNoUnlock(t *testing.T) {
	now := time.Now().Unix()
	oldNow := clockNow
	t.Cleanup(func() { clockNow = oldNow })
	clockNow = func() time.Time { return time.Unix(now, 0) }
	c, tables, _ := startIPUnlockCore(t)
	beyond := strconv.FormatInt(now+86401, 10)
	for body, field := range map[string]string{
		`{"requestId":"i1","unlocks":[{"address":"192.0.2.300","table":"pfB_Abuse_v4","expires":` + soon + `}]}`:                                                                     "unlocks[0].address",
		`{"requestId":"i2","unlocks":[{"address":"192.0.2.0/24","table":"pfB_Abuse_v4","expires":` + soon + `}]}`:                                                                    "unlocks[0].address",
		`{"requestId":"i3","unlocks":[{"address":"192.0.2.1","table":"pfB Abuse","expires":` + soon + `}]}`:                                                                          "unlocks[0].table",
		`{"requestId":"i4","unlocks":[{"address":"192.0.2.1","table":"pfB_Abuse_v4"}]}`:                                                                                              "unlocks[0].expires",
		`{"requestId":"i5","unlocks":[{"address":"192.0.2.1","table":"pfB_Abuse_v4","expires":` + beyond + `}]}`:                                                                     "unlocks[0].expires",
		`{"requestId":"i6","unlocks":[{"address":"192.0.2.1","table":"pfB_Abuse_v4","expires":` + soon + `},{"address":"192.0.2.1","table":"pfB_Abuse_v4","expires":` + soon + `}]}`: "unlocks[1].address",
		`{"requestId":"i7"}`: "unlocks",
		`{"requestId":"i8","unlocks":[{"address":"192.0.2.1","table":"pfB_Abuse_v6","expires":` + soon + `}]}`:        "unlocks[0].table",
		`{"requestId":"i9","unlocks":[{"address":"::ffff:192.0.2.1","table":"pfB_Abuse_v4","expires":` + soon + `}]}`: "unlocks[0].address",
		`{"requestId":"i10","unlocks":[{"address":"fe80::1%em0","table":"pfB_Abuse_v6","expires":` + soon + `}]}`:     "unlocks[0].address",
		`{"requestId":"i11","unlocks":[],"exempt":["not an address"]}`:                                                "exempt[0]",
	} {
		wantError(t, c.post("SetTemporaryIPUnlocks", body), http.StatusBadRequest, codeInvalidArgument, field)
	}
	wantJSON(t, c.post("GetTemporaryIPUnlocks", `{}`), http.StatusOK, `{"unlocks":[]}`)
	if got := tables.did(); len(got) != 0 {
		t.Errorf("a refused Set had the Outpost run %q", got)
	}
}

// Scenario: a Set while an Update runs is answered as queued, and Get says so.
func TestSetTemporaryIPUnlocksWhileAnUpdateRunsIsQueued(t *testing.T) {
	c, tables, f := startIPUnlockCore(t)
	wantJSON(t, c.post("StartUpdate", `{"requestId":"u1","trigger":"manual"}`), http.StatusOK, `{}`)
	t.Cleanup(func() { f.release(); c.waitFinished("manual") })
	wantJSON(t, c.post("SetTemporaryIPUnlocks", `{"requestId":"i1","unlocks":[{"address":"192.0.2.1","table":"pfB_Abuse_v4","expires":`+soon+`}]}`),
		http.StatusOK, `{"queued":true}`)
	wantJSON(t, c.post("GetTemporaryIPUnlocks", `{}`), http.StatusOK,
		`{"unlocks":[{"address":"192.0.2.1","table":"pfB_Abuse_v4","expires":`+soon+`}],"queued":true}`)
	if got := tables.did(); len(got) != 0 {
		t.Errorf("the Outpost ran %q while the Update ran", got)
	}
}

// The page shows Core's refusal: only the job's own reason, its last line, never what pfSense's PHP prints before it.
func TestAnIPHoleJobFailureNamesOnlyTheJobsReason(t *testing.T) {
	out := "Deprecated: Using ${var} in strings is deprecated in /etc/inc/util.inc on line 170\n" +
		"Warning: Undefined variable $ARCH in /etc/inc/config.inc on line 47\n" +
		"iphole: 203.0.113.77 is not currently blocked by pfB_Exact_v4.\n"
	if got, want := process.JobReason(out), "iphole: 203.0.113.77 is not currently blocked by pfB_Exact_v4."; got != want {
		t.Errorf("process.JobReason = %q, want %q", got, want)
	}
	if got := process.JobReason(" \n"); got != "" {
		t.Errorf("process.JobReason of no output = %q, want empty", got)
	}
}

// Scenario: a Core that was down when an IP unlock expired puts the address back as it starts.
//
// GIVEN 192.0.2.1 unlocked from pfB_Abuse_v4 for a minute, and Core stopped
// WHEN Core starts again a minute after the expiry, with no wait of its clock ever ending
// THEN the Outpost puts the address back and Core holds no unlock.
func TestACoreStartedAfterAnIPUnlocksExpiryPutsTheAddressBackAsItStarts(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	clk := useWallClock(t, now)
	store := holeStore(t)
	dir := t.TempDir()
	first := &fakeTables{}
	h := newIPHoles(store, filepath.Join(dir, "ip-unlocks.pending"), t.Logf)
	h.job = first.job
	l := newLedger(store, nil, map[string]func(tempAction) error{ipUnlockKind: h.undo}, t.Logf)
	h.temp = l
	ctx, cancel := context.WithCancel(context.Background())
	l.start(ctx)
	h.start(ctx)
	exp := now.Add(time.Minute)
	if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{hole("192.0.2.1", "pfB_Abuse_v4", exp)}}); err != nil {
		t.Fatal(err)
	}
	cancel()
	h.close()
	l.close()

	clk.mu.Lock()
	clk.now, clk.waits = exp.Add(time.Minute), nil // the waits the stopped Core asked for never end
	clk.mu.Unlock()
	tables := &fakeTables{}
	newHoles(t, store, nil, tables, dir)
	waitFor(t, func() bool { return slices.Equal(tables.did(), []string{"restore pfB_Abuse_v4 192.0.2.1"}) })
	waitFor(t, func() bool { return len(storedHoles(t, store)) == 0 })
}

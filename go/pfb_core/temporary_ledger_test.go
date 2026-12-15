package main

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// issue #1508 (owner amendment, 2026-12-14): the ledger of temporary actions, one timer per entry.

var ledgerNow = time.Unix(1_900_000_000, 0)

// unlockAction is the ledger entry of a temporary DNSBL unlock of domain until expires.
func unlockAction(domain string, expires int64) tempAction {
	return tempAction{Kind: dnsblUnlockKind, Target: domain, Scope: "DNSBL", Expires: expires}
}

// unlockLedger is a ledger over a store holding a DNSBL publication with unlocks, its clock at ledgerNow, its waits given by
// after, stopped when the test ends.
func unlockLedger(t *testing.T, gate *update.Gate, after func(time.Duration) <-chan time.Time, unlocks ...dnsbl.Unlock) (*ledger, *resources.Store) {
	t.Helper()
	store := resources.Open(t.TempDir())
	if _, err := dnsbl.Publish(store, dnsbl.Set{Whitelist: []string{"w.example"}, Unlock: unlocks}); err != nil {
		t.Fatal(err)
	}
	l := newLedger(store, gate, map[string]func(tempAction) error{dnsblUnlockKind: dnsblUnlockUndo(store, nil)}, t.Logf)
	l.now, l.after = func() time.Time { return ledgerNow }, after
	t.Cleanup(l.close)
	return l, store
}

func ledgerHolds(t *testing.T, l *ledger) []tempAction {
	t.Helper()
	held, err := l.read()
	if err != nil {
		t.Fatal(err)
	}
	return held
}

// Scenario: each undo ends exactly its own action.
//
// GIVEN unlocks of past.example (expiring now) and live.example (a minute ahead), and ledger entries for both plus an older
// unlock of live.example that the later one replaced
// WHEN the ledger starts
// THEN the past-due entries leave the ledger, the manifest holds live.example alone, and live.example's entry waits for its
// expiry.
func TestEachUndoEndsExactlyItsOwnAction(t *testing.T) {
	past := dnsbl.Unlock{Domain: "past.example", Type: "DNSBL", Expires: ledgerNow.Unix()}
	live := dnsbl.Unlock{Domain: "live.example", Type: "DNSBL", Expires: ledgerNow.Unix() + 60}
	waits := make(chan time.Duration, 8)
	l, store := unlockLedger(t, nil, func(d time.Duration) <-chan time.Time { waits <- d; return nil }, past, live)
	older := unlockAction("live.example", ledgerNow.Unix()-600)
	if err := l.record(older, unlockAction("past.example", past.Expires), unlockAction("live.example", live.Expires)); err != nil {
		t.Fatal(err)
	}

	l.start(context.Background())
	waitFor(t, func() bool { return len(ledgerHolds(t, l)) == 1 })
	if got := ledgerHolds(t, l); !slices.Equal(got, []tempAction{unlockAction("live.example", live.Expires)}) {
		t.Errorf("the ledger holds %v, want live.example's entry alone", got)
	}
	if got, err := dnsbl.Unlocks(store); err != nil || !slices.Equal(got, []dnsbl.Unlock{live}) {
		t.Errorf("the manifest unlocks %v, %v; want %v alone", got, err, live)
	}
	select {
	case d := <-waits:
		if d != time.Minute {
			t.Errorf("live.example's timer waits %v, want the minute to its expiry", d)
		}
	case <-time.After(watchdog):
		t.Fatalf("STUCK: live.example's timer was not scheduled within the %v watchdog", watchdog)
	}
}

// Scenario: an undo refused while an Update runs stays in the ledger and is retried with a bounded backoff.
//
// GIVEN a past-due unlock and an Update running
// WHEN its undo fails six times
// THEN the entry and the unlock stay, and the retries wait 5, 10, 20, 40, 60 and 60 s;
// WHEN the Update ends and the next retry runs
// THEN the unlock and its entry are gone.
func TestAFailedUndoStaysAndIsRetriedWithABoundedBackoff(t *testing.T) {
	release, running := make(chan struct{}), make(chan struct{})
	var released sync.Once
	t.Cleanup(func() { released.Do(func() { close(release) }) }) // a failed assertion still ends the Update
	gate := update.New(filepath.Join(t.TempDir(), "update.log"), func(context.Context, update.Request, *os.File) (update.Result, error) {
		close(running)
		<-release
		return update.Result{}, nil
	}, nil)
	if err := gate.Start(update.Request{}, nil); err != nil {
		t.Fatal(err)
	}
	<-running
	type wait struct {
		d  time.Duration
		ch chan time.Time
	}
	waits := make(chan wait, 1) // one more retry than the test takes still reaches the timer's cancellation
	l, store := unlockLedger(t, gate, func(d time.Duration) <-chan time.Time {
		w := wait{d, make(chan time.Time, 1)}
		waits <- w
		return w.ch
	}, dnsbl.Unlock{Domain: "past.example", Type: "DNSBL", Expires: ledgerNow.Unix()})
	a := unlockAction("past.example", ledgerNow.Unix())
	if err := l.record(a); err != nil {
		t.Fatal(err)
	}

	l.start(context.Background())
	var got []time.Duration
	var w wait
	for range 6 {
		select {
		case w = <-waits:
		case <-time.After(watchdog):
			t.Fatalf("STUCK: no retry was scheduled within the %v watchdog after %v", watchdog, got)
		}
		got = append(got, w.d)
		if held := ledgerHolds(t, l); !slices.Equal(held, []tempAction{a}) {
			t.Fatalf("after a failed undo the ledger holds %v, want the entry kept", held)
		}
		if len(got) < 6 {
			w.ch <- ledgerNow
		}
	}
	if want := []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second, time.Minute, time.Minute}; !slices.Equal(got, want) {
		t.Errorf("the retries waited %v, want %v", got, want)
	}
	if held, _ := dnsbl.Unlocks(store); len(held) != 1 {
		t.Errorf("during the Update the manifest unlocks %v, want the unlock kept", held)
	}

	released.Do(func() { close(release) })
	waitFor(t, func() bool { return gate.Hold(func() error { return nil }) == nil })
	w.ch <- ledgerNow
	waitFor(t, func() bool { return len(ledgerHolds(t, l)) == 0 })
	if held, err := dnsbl.Unlocks(store); err != nil || len(held) != 0 {
		t.Errorf("after the retry the manifest unlocks %v, %v; want none", held, err)
	}
}

// Scenario: an Update that ends unlocks just before an undo is admitted is not undone by the undo.
//
// GIVEN a past-due and an unexpired unlock, and the past-due one's entry
// WHEN an Update's build (whose whitelist covers the unexpired one) publishes without both after the timer fired but
// before the gate admits the undo
// THEN the undo brings neither back.
func TestAnUndoKeepsWhatAnUpdateEndedBeforeItsAdmission(t *testing.T) {
	gate := update.New(filepath.Join(t.TempDir(), "update.log"), nil, nil)
	l, store := unlockLedger(t, gate, func(time.Duration) <-chan time.Time { return nil },
		dnsbl.Unlock{Domain: "past.example", Type: "DNSBL", Expires: ledgerNow.Unix()},
		dnsbl.Unlock{Domain: "live.example", Type: "DNSBL", Expires: ledgerNow.Unix() + 60})
	if err := l.record(unlockAction("past.example", ledgerNow.Unix())); err != nil {
		t.Fatal(err)
	}
	gate.Admit = func(string) (*update.Admission, error) {
		// the Update that held the gate until now published its build without the unlocks
		_, _, err := dnsbl.SetUnlocks(store, nil)
		return nil, err
	}

	l.start(context.Background())
	waitFor(t, func() bool { return len(ledgerHolds(t, l)) == 0 })
	if got, err := dnsbl.Unlocks(store); err != nil || len(got) != 0 {
		t.Errorf("after the undo Unlocks = %v, %v; want none: the undo brought back what the Update ended", got, err)
	}
}

// An undo whose write fails says it tried, so pfB-DNS reads the unlocks again: a store can make the new manifest visible
// before it reports the error, and the retry then finds nothing to end and would never tell it.
func TestEndUnlockSaysItTriedAWriteThatFailed(t *testing.T) {
	dir := t.TempDir()
	store := resources.Open(dir)
	gen, err := dnsbl.Publish(store, dnsbl.Set{Unlock: []dnsbl.Unlock{{Domain: "past.example", Type: "DNSBL", Expires: ledgerNow.Unix()}}})
	if err != nil {
		t.Fatal(err)
	}
	// a folder where the manifest's next body goes: its write fails, for root as well
	if err := os.Mkdir(filepath.Join(dir, "dnsbl~manifest."+strconv.FormatUint(gen.Generation+1, 10)+".body"), 0o700); err != nil {
		t.Fatal(err)
	}

	tried, err := dnsbl.EndUnlock(store, dnsbl.Unlock{Domain: "past.example", Type: "DNSBL", Expires: ledgerNow.Unix()})
	if err == nil {
		t.Fatal("EndUnlock wrote into a read-only store")
	}
	if !tried {
		t.Errorf("EndUnlock = false, %v; want true: pfB-DNS must read the unlocks again after a write was tried", err)
	}
}

// A Set records each unlock in the ledger, with its type and expiry, and the ledger survives Core: a new ledger over the
// store reads the same entry.
func TestSetTemporaryUnlocksRecordsEachUnlockInTheLedger(t *testing.T) {
	expires := clockNow().Add(time.Minute).Unix()
	l, store := unlockLedger(t, nil, func(time.Duration) <-chan time.Time { return nil })
	m := unlockMethods(store, l)["SetTemporaryUnlocks"]
	if _, err := m.call(context.Background(), []byte(`{"requestId":"r","unlocks":[{"domain":"a.example","type":"DNSBL","expires":`+
		strconv.FormatInt(expires, 10)+`}]}`)); err != nil {
		t.Fatalf("SetTemporaryUnlocks: %v", err)
	}
	reread := newLedger(store, nil, nil, t.Logf)
	if got := ledgerHolds(t, reread); !slices.Equal(got, []tempAction{unlockAction("a.example", expires)}) {
		t.Errorf("the ledger holds %v, want a.example's unlock until %d", got, expires)
	}
}

// A Lock ends an unlock whatever the ledger's state: only an unlock a Set adds is recorded, so a ledger that cannot be read
// neither refuses a Set that keeps an unlock nor keeps a domain unlocked.
func TestALockEndsAnUnlockWhenTheLedgerCannotBeRead(t *testing.T) {
	expires := clockNow().Add(time.Minute).Unix()
	dir := t.TempDir()
	store := resources.Open(dir)
	if _, err := dnsbl.Publish(store, dnsbl.Set{Whitelist: []string{"w.example"}}); err != nil {
		t.Fatal(err)
	}
	l := newLedger(store, nil, nil, t.Logf)
	m := unlockMethods(store, l)["SetTemporaryUnlocks"]
	if _, err := m.call(context.Background(), []byte(`{"requestId":"u","unlocks":[{"domain":"a.example","type":"DNSBL","expires":`+
		strconv.FormatInt(expires, 10)+`}]}`)); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	cur, err := store.Current(temporaryID)
	if err != nil {
		t.Fatal(err)
	}
	body := filepath.Join(dir, temporaryID+"."+strconv.FormatUint(cur.Generation, 10)+".body")
	if err := os.Remove(body); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(body, 0o700); err != nil { // the ledger's body cannot be read
		t.Fatal(err)
	}
	if _, err := l.read(); err == nil {
		t.Fatal("the ledger is still readable")
	}

	keep := `{"requestId":"k","unlocks":[{"domain":"a.example","type":"DNSBL","expires":` + strconv.FormatInt(expires, 10) + `}]}`
	if _, err := m.call(context.Background(), []byte(keep)); err != nil {
		t.Errorf("a Set that keeps the unlock, with an unreadable ledger: %v; want it accepted", err)
	}
	if _, err := m.call(context.Background(), []byte(`{"requestId":"l","unlocks":[]}`)); err != nil {
		t.Errorf("Lock with an unreadable ledger: %v; want the unlock ended", err)
	}
	if got, err := dnsbl.Unlocks(store); err != nil || len(got) != 0 {
		t.Errorf("after the Lock the manifest unlocks %v, %v; want none", got, err)
	}
}

// A Set whose ledger write fails changes no unlock: the ledger is written before the unlock takes effect.
func TestSetTemporaryUnlocksChangesNothingWhenTheLedgerCannotBeWritten(t *testing.T) {
	dir := t.TempDir()
	store := resources.Open(dir)
	if _, err := dnsbl.Publish(store, dnsbl.Set{Whitelist: []string{"w.example"}}); err != nil {
		t.Fatal(err)
	}
	// a folder where the ledger's first body goes: its write fails, while the manifest's still succeeds
	if err := os.Mkdir(filepath.Join(dir, temporaryID+".1.body"), 0o700); err != nil {
		t.Fatal(err)
	}
	l := newLedger(store, nil, nil, t.Logf)
	m := unlockMethods(store, l)["SetTemporaryUnlocks"]
	_, err := m.call(context.Background(), []byte(`{"requestId":"r","unlocks":[{"domain":"a.example","type":"DNSBL","expires":`+
		strconv.FormatInt(clockNow().Add(time.Minute).Unix(), 10)+`}]}`))
	if err == nil {
		t.Fatal("SetTemporaryUnlocks succeeded with an unwritable ledger")
	}
	if got, err := dnsbl.Unlocks(store); err != nil || len(got) != 0 {
		t.Errorf("after the failed Set the manifest unlocks %v, %v; want none", got, err)
	}
}

// Scenario: an entry follows the wall clock (issue #1508: each expiry is an absolute wall-clock time), which NTP may step.
//
// GIVEN an unlock an hour from now
// WHEN the ledger starts, THEN its timer waits 10 minutes at most, so a forward step is seen within that;
// WHEN that wait ends with the wall clock still before the expiry (stepped back), THEN nothing ends and it waits again;
// WHEN the wall clock has reached the expiry at the next wait's end (stepped forward), THEN the unlock ends.
func TestATimerEndsItsActionOnlyOnceTheWallClockReachesItsExpiry(t *testing.T) {
	type wait struct {
		d  time.Duration
		ch chan time.Time
	}
	waits := make(chan wait, 1)
	var mu sync.Mutex
	now := ledgerNow
	expires := ledgerNow.Add(time.Hour).Unix()
	l, store := unlockLedger(t, nil, func(d time.Duration) <-chan time.Time {
		w := wait{d, make(chan time.Time, 1)}
		waits <- w
		return w.ch
	}, dnsbl.Unlock{Domain: "a.example", Type: "DNSBL", Expires: expires})
	l.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	if err := l.record(unlockAction("a.example", expires)); err != nil {
		t.Fatal(err)
	}
	next := func() wait {
		t.Helper()
		select {
		case w := <-waits:
			return w
		case <-time.After(watchdog):
			t.Fatalf("STUCK: no wait was asked for within the %v watchdog", watchdog)
			return wait{}
		}
	}

	l.start(context.Background())
	w := next()
	if w.d != 10*time.Minute {
		t.Errorf("the first wait is %v, want 10m: an hour-long wait misses a forward clock step", w.d)
	}
	w.ch <- now // the clock was stepped back: still an hour before the expiry
	if w = next(); w.d != 10*time.Minute {
		t.Errorf("after a wait that ended early the next wait is %v, want 10m", w.d)
	}
	if held := ledgerHolds(t, l); len(held) != 1 {
		t.Errorf("before the expiry the ledger holds %v, want the entry kept", held)
	}
	mu.Lock()
	now = time.Unix(expires, 0) // the clock was stepped forward past the expiry
	mu.Unlock()
	w.ch <- now
	waitFor(t, func() bool { return len(ledgerHolds(t, l)) == 0 })
	if got, err := dnsbl.Unlocks(store); err != nil || len(got) != 0 {
		t.Errorf("after the expiry the manifest unlocks %v, %v; want none", got, err)
	}
}

// A recorded action's timer already waits when record returns, so a Set's answer means its wait exists: a clock that moves
// after the answer ends it.
func TestATimerWaitsOnceItsActionIsRecorded(t *testing.T) {
	waits := make(chan time.Duration, 1)
	l, _ := unlockLedger(t, nil, func(d time.Duration) <-chan time.Time { waits <- d; return nil })
	l.start(context.Background())
	if err := l.hold(func() error { return l.record(unlockAction("a.example", ledgerNow.Unix()+60)) }); err != nil {
		t.Fatal(err)
	}
	select {
	case d := <-waits:
		if d != time.Minute {
			t.Errorf("the timer waits %v, want the minute to its expiry", d)
		}
	default:
		t.Error("record returned before the timer asked for its wait")
	}
}

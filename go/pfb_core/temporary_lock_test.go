package main

import (
	"context"
	"encoding/json"
	"net/http"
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

// issue #1508 (owner amendment, 2026-12-14): a temporary DNSBL lock (the Relock of a whitelisted domain) is its own kind of
// temporary action, which Core undoes at its expiry from the ledger, like an unlock.

// lockAction is the ledger entry of a temporary DNSBL lock of domain until expires.
func lockAction(domain string, expires int64) tempAction {
	return tempAction{Kind: "dnsbl-lock", Target: domain, Scope: "DNSBL", Expires: expires}
}

// Scenario: a lock of a whitelisted domain ends at its own expiry, not at the next minute.
//
// GIVEN Core hosting pfB-DNS, its clock 15 s past a minute, and a domain a feed lists and the whitelist allows
// WHEN the domain is locked for 30 s
// THEN pfB-DNS blocks it;
// WHEN the clock reaches the expiry, 15 s before the next minute
// THEN the manifest holds no lock, the ledger no entry, and the whitelist allows the domain again.
func TestATemporaryLockEndsAtItsOwnExpiryNotAtTheNextMinute(t *testing.T) {
	start := time.Unix(time.Now().Unix()/60*60+15, 0)
	clk := useWallClock(t, start)
	dir := scratchDir(t)
	set := blockingSet("relocked.example")
	set.Whitelist = []string{"relocked.example"}
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), set)
	storeDir := filepath.Join(dir, "store")
	if _, err := dnsbl.Publish(resources.Open(storeDir), set); err != nil {
		t.Fatal(err)
	}
	h := startDNSCore(t, dir, nil, "--resource-dir", storeDir)
	waitFor(t, func() bool { return h.forwarded("relocked.example") })

	expires := start.Add(30 * time.Second)
	wantJSON(t, h.post("SetTemporaryUnlocks", `{"requestId":"lk1","unlocks":[{"domain":"relocked.example","type":"DNSBL","expires":`+
		strconv.FormatInt(expires.Unix(), 10)+`,"lock":true}]}`), 200, `{}`)
	waitFor(t, func() bool { return h.blocked("relocked.example") })

	clk.set(expires) // the waits were asked for before the Set answered and pfB-DNS blocked
	waitFor(t, func() bool { return h.forwarded("relocked.example") })
	store := resources.Open(storeDir)
	waitFor(t, func() bool { // the timer's undo republishes the manifest after pfB-DNS read the locks again
		got, err := dnsbl.Unlocks(store)
		return err == nil && len(got) == 0
	})
	reread := newLedger(store, nil, nil, t.Logf)
	waitFor(t, func() bool { return len(ledgerHolds(t, reread)) == 0 }) // the undo removes the entry after it ends the lock
}

// Scenario: a Core that was down when a lock expired ends it as it starts.
//
// GIVEN a whitelisted domain locked for a minute through Core, and Core stopped
// WHEN Core starts again a minute after the expiry, with no wait of its clock ever ending
// THEN the manifest holds no lock and the ledger no entry.
func TestACoreStartedAfterALocksExpiryEndsItAsItStarts(t *testing.T) {
	start := time.Unix(time.Now().Unix(), 0)
	clk := useWallClock(t, start)
	dir := scratchDir(t)
	storeDir := filepath.Join(dir, "store")
	store := resources.Open(storeDir)
	set := blockingSet("relocked.example")
	set.Whitelist = []string{"relocked.example"}
	if _, err := dnsbl.Publish(store, set); err != nil {
		t.Fatal(err)
	}
	c := startCore(t, dir, "--resource-dir", storeDir)
	expires := start.Add(time.Minute)
	wantJSON(t, c.post("SetTemporaryUnlocks", `{"requestId":"lk1","unlocks":[{"domain":"relocked.example","type":"DNSBL","expires":`+
		strconv.FormatInt(expires.Unix(), 10)+`,"lock":true}]}`), 200, `{}`)
	if code := c.stop(); code != 0 {
		t.Fatalf("Core exited %d", code)
	}
	lock := dnsbl.Unlock{Domain: "relocked.example", Type: "DNSBL", Expires: expires.Unix(), Lock: true}
	if got, err := dnsbl.Unlocks(store); err != nil || !slices.Equal(got, []dnsbl.Unlock{lock}) {
		t.Fatalf("before the restart the manifest holds %v, %v; want %v", got, err, lock)
	}
	if got := ledgerHolds(t, newLedger(store, nil, nil, t.Logf)); !slices.Equal(got, []tempAction{lockAction("relocked.example", expires.Unix())}) {
		t.Fatalf("before the restart the ledger holds %v; want the lock's entry", got)
	}

	clk.mu.Lock()
	clk.now, clk.waits = expires.Add(time.Minute), nil // the waits the stopped Core asked for never end
	clk.mu.Unlock()
	startCore(t, dir, "--resource-dir", storeDir)
	waitFor(t, func() bool {
		got, err := dnsbl.Unlocks(store)
		return err == nil && len(got) == 0
	})
	reread := newLedger(store, nil, nil, t.Logf)
	waitFor(t, func() bool { return len(ledgerHolds(t, reread)) == 0 }) // the undo removes the entry after it ends the lock
}

// A Set records a lock in the ledger as a lock and an unlock as an unlock, each with its type and expiry: the undo of one
// must not be taken for the other's.
func TestSetTemporaryUnlocksRecordsALockAsALock(t *testing.T) {
	expires := clockNow().Add(time.Minute).Unix()
	l, store := unlockLedger(t, nil, func(time.Duration) <-chan time.Time { return nil })
	m := unlockMethods(store, l)["SetTemporaryUnlocks"]
	if _, err := m.call(context.Background(), []byte(`{"requestId":"r","unlocks":[`+
		`{"domain":"a.example","type":"DNSBL","expires":`+strconv.FormatInt(expires, 10)+`},`+
		`{"domain":"w.example","type":"DNSBL","expires":`+strconv.FormatInt(expires, 10)+`,"lock":true}]}`)); err != nil {
		t.Fatalf("SetTemporaryUnlocks: %v", err)
	}
	want := []tempAction{unlockAction("a.example", expires), lockAction("w.example", expires)}
	got := ledgerHolds(t, newLedger(store, nil, nil, t.Logf))
	if len(got) != len(want) || !slices.Contains(got, want[0]) || !slices.Contains(got, want[1]) { // the store orders its rows
		t.Errorf("the ledger holds %v, want %v", got, want)
	}
}

// A Set whose ledger write fails changes no lock: the ledger is written before the lock takes effect.
func TestSetTemporaryUnlocksChangesNoLockWhenTheLedgerCannotBeWritten(t *testing.T) {
	dir := t.TempDir()
	store := resources.Open(dir)
	if _, err := dnsbl.Publish(store, dnsbl.Set{Whitelist: []string{"w.example"}}); err != nil {
		t.Fatal(err)
	}
	// a folder where the ledger's first body goes: its write fails, while the manifest's still succeeds
	if err := os.Mkdir(filepath.Join(dir, temporaryID+".1.body"), 0o700); err != nil {
		t.Fatal(err)
	}
	m := unlockMethods(store, newLedger(store, nil, nil, t.Logf))["SetTemporaryUnlocks"]
	_, err := m.call(context.Background(), []byte(`{"requestId":"r","unlocks":[{"domain":"w.example","type":"DNSBL","expires":`+
		strconv.FormatInt(clockNow().Add(time.Minute).Unix(), 10)+`,"lock":true}]}`))
	if err == nil {
		t.Fatal("SetTemporaryUnlocks succeeded with an unwritable ledger")
	}
	if got, err := dnsbl.Unlocks(store); err != nil || len(got) != 0 {
		t.Errorf("after the failed Set the manifest holds %v, %v; want no lock", got, err)
	}
}

// Scenario: the undo of a lock refused while an Update runs stays in the ledger and is retried; once admitted it ends that
// lock alone.
//
// GIVEN a past-due lock of w.example, an unexpired unlock of a.example, and an Update running
// WHEN the lock's undo is refused
// THEN its entry and the lock stay, and a retry is scheduled;
// WHEN the Update ends and the retry runs
// THEN the lock and its entry are gone, and a.example's unlock stays.
func TestAFailedLockUndoStaysAndIsRetried(t *testing.T) {
	release, running := make(chan struct{}), make(chan struct{})
	var released sync.Once
	gate := update.New(filepath.Join(t.TempDir(), "update.log"), func(context.Context, update.Request, *os.File) (update.Result, error) {
		close(running)
		<-release
		return update.Result{}, nil
	}, nil)
	t.Cleanup(func() { // a failed assertion still ends the Update, and its log is closed before the test ends
		released.Do(func() { close(release) })
		gate.Stop()
	})
	if err := gate.Start(update.Request{}, nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-running:
	case <-time.After(watchdog):
		t.Fatalf("STUCK: the Update did not start within the %v watchdog", watchdog)
	}
	retries := make(chan chan time.Time, 1)
	lock := dnsbl.Unlock{Domain: "w.example", Type: "DNSBL", Expires: ledgerNow.Unix(), Lock: true}
	unlock := dnsbl.Unlock{Domain: "a.example", Type: "DNSBL", Expires: ledgerNow.Unix() + 600}
	store := resources.Open(t.TempDir())
	if _, err := dnsbl.Publish(store, dnsbl.Set{Whitelist: []string{"w.example"}, Unlock: []dnsbl.Unlock{lock, unlock}}); err != nil {
		t.Fatal(err)
	}
	undo := dnsblUnlockUndo(store, nil)
	l := newLedger(store, gate, map[string]func(tempAction) error{"dnsbl-unlock": undo, "dnsbl-lock": undo}, t.Logf)
	l.now = func() time.Time { return ledgerNow }
	l.after = func(time.Duration) <-chan time.Time {
		ch := make(chan time.Time, 1)
		select {
		case retries <- ch:
		default: // a later wait: never ends
		}
		return ch
	}
	t.Cleanup(l.close)
	entry := lockAction("w.example", lock.Expires)
	if err := l.record(entry); err != nil {
		t.Fatal(err)
	}

	l.start(context.Background())
	var retry chan time.Time
	select {
	case retry = <-retries:
	case <-time.After(watchdog):
		t.Fatalf("STUCK: no retry was scheduled within the %v watchdog", watchdog)
	}
	if held := ledgerHolds(t, l); !slices.Equal(held, []tempAction{entry}) {
		t.Errorf("after the refused undo the ledger holds %v, want the lock's entry kept", held)
	}
	if got, _ := dnsbl.Unlocks(store); !slices.Equal(got, []dnsbl.Unlock{lock, unlock}) {
		t.Errorf("during the Update the manifest holds %v, want the lock and the unlock kept", got)
	}

	released.Do(func() { close(release) })
	waitFor(t, func() bool { return gate.Hold(func() error { return nil }) == nil })
	retry <- ledgerNow
	waitFor(t, func() bool { return len(ledgerHolds(t, l)) == 0 })
	if got, err := dnsbl.Unlocks(store); err != nil || !slices.Equal(got, []dnsbl.Unlock{unlock}) {
		t.Errorf("after the retry the manifest holds %v, %v; want a.example's unlock alone", got, err)
	}
}

// Scenario: a lock ends at its own expiry while an Update runs.
//
// GIVEN Core hosting pfB-DNS and a domain a feed lists and the whitelist allows, locked for 30 s
// WHEN an Update starts and is still running as the clock reaches the expiry
// THEN pfB-DNS allows the domain again before the Update ends.
func TestATemporaryLockEndsAtItsExpiryWhileAnUpdateRuns(t *testing.T) {
	holdQuarters(t)
	start := time.Unix(time.Now().Unix()/60*60+15, 0) // so that Core's minute clock does not wait for the expiry too
	clk := useWallClock(t, start)
	f := newFakeUpdate(t)
	dir := scratchDir(t)
	set := blockingSet("relocked.example")
	set.Whitelist = []string{"relocked.example"}
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), set)
	storeDir := filepath.Join(dir, "store")
	if _, err := dnsbl.Publish(resources.Open(storeDir), set); err != nil {
		t.Fatal(err)
	}
	h := startDNSCore(t, dir, nil, "--update-cmd", f.path, "--resource-dir", storeDir)
	waitFor(t, func() bool { return h.forwarded("relocked.example") })
	expires := start.Add(30 * time.Second)
	wantJSON(t, h.post("SetTemporaryUnlocks", `{"requestId":"lk1","unlocks":[{"domain":"relocked.example","type":"DNSBL","expires":`+
		strconv.FormatInt(expires.Unix(), 10)+`,"lock":true}]}`), 200, `{}`)
	waitFor(t, func() bool { return h.blocked("relocked.example") })
	wantJSON(t, h.post("StartUpdate", `{"requestId":"u1","trigger":"manual"}`), 200, `{}`)
	t.Cleanup(func() { f.release(); h.waitFinished("manual") })

	waitFor(t, func() bool { return clk.waitsAt(expires) >= 2 }) // the ledger's wait and pfB-DNS's own, which the Update does not hold up
	clk.set(expires)
	clk.runUntil(t, func() bool { return h.forwarded("relocked.example") })
	var v updateView
	if got := h.post("GetUpdate", `{}`); got.status != 200 || json.Unmarshal(got.body, &v) != nil || !v.Running {
		t.Errorf("GetUpdate = %d %s; want the Update still running when the domain is allowed again", got.status, got.body)
	}
}

// Without a DNSBL build a Set that adds a lock is refused before it writes anything, the ledger included: the lock would be
// kept nowhere, and its ledger entry would outlive the refusal.
func TestSetTemporaryUnlocksWithoutAPublicationRefusesALockAndWritesNothing(t *testing.T) {
	holdQuarters(t)
	f := newFakeUpdate(t)
	dir := scratchDir(t)
	storeDir := filepath.Join(dir, "store")
	if err := os.Mkdir(storeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	c := startCore(t, dir, "--update-cmd", f.path, "--resource-dir", storeDir)

	wantError(t, c.post("SetTemporaryUnlocks", `{"requestId":"lk1","unlocks":[{"domain":"w.example","type":"DNSBL","expires":`+soon+
		`,"lock":true}]}`), http.StatusConflict, codeConflict)
	if ids, err := resources.Open(storeDir).IDs(""); err != nil || len(ids) != 0 {
		t.Errorf("the store holds %v (%v), want nothing: not even the ledger of temporary actions", ids, err)
	}
}

// A Set that keeps a lock is accepted while the ledger cannot be read: the lock was recorded when it was added, and only what a
// Set adds is recorded.
func TestASetThatKeepsALockIsAcceptedWhenTheLedgerCannotBeRead(t *testing.T) {
	expires := strconv.FormatInt(clockNow().Add(time.Minute).Unix(), 10)
	dir := t.TempDir()
	store := resources.Open(dir)
	if _, err := dnsbl.Publish(store, dnsbl.Set{Whitelist: []string{"w.example"}}); err != nil {
		t.Fatal(err)
	}
	l := newLedger(store, nil, nil, t.Logf)
	m := unlockMethods(store, l)["SetTemporaryUnlocks"]
	lock := []byte(`{"requestId":"lk","unlocks":[{"domain":"w.example","type":"DNSBL","expires":` + expires + `,"lock":true}]}`)
	if _, err := m.call(context.Background(), lock); err != nil {
		t.Fatalf("Relock: %v", err)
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

	if _, err := m.call(context.Background(), lock); err != nil {
		t.Errorf("a Set that keeps the lock, with an unreadable ledger: %v; want it accepted", err)
	}
	if got, err := dnsbl.Unlocks(store); err != nil || len(got) != 1 || !got[0].Lock || got[0].Domain != "w.example" {
		t.Errorf("after the Set the manifest holds %v, %v; want w.example's lock kept", got, err)
	}
}

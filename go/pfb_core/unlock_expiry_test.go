package main

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// issue #1508 (owner, 2026-12-14): each temporary unlock ends on its own at its expiry; Core checks every minute.

// unlockStore is a store holding a DNSBL publication with unlocks.
func unlockStore(t *testing.T, unlocks ...dnsbl.Unlock) *resources.Store {
	t.Helper()
	store := resources.Open(t.TempDir())
	if _, err := dnsbl.Publish(store, dnsbl.Set{Whitelist: []string{"w.example"}, Unlock: unlocks}); err != nil {
		t.Fatal(err)
	}
	return store
}

// Scenario: the minute check ends what is past due, keeps the rest, and leaves an unchanged set alone.
//
// GIVEN a past-due and an unexpired unlock (as Core finds them when it starts after the expiry)
// WHEN the first check runs, THEN it ends the past-due one alone;
// WHEN the next check runs with nothing past due, THEN it changes nothing and the manifest keeps its generation.
func TestExpireUnlocksEndsThePastDueUnlocksAlone(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	past := dnsbl.Unlock{Domain: "past.example", Type: "DNSBL", Expires: now.Unix()}
	live := dnsbl.Unlock{Domain: "live.example", Type: "DNSBL", Expires: now.Unix() + 1}
	store := unlockStore(t, past, live)

	ended, err := expireUnlocks(store, nil, now)
	if !ended || err != nil {
		t.Fatalf("expireUnlocks = %t, %v; want the past-due unlock ended", ended, err)
	}
	if got, err := dnsbl.Unlocks(store); err != nil || !slices.Equal(got, []dnsbl.Unlock{live}) {
		t.Fatalf("after the check Unlocks = %v, %v; want %v alone", got, err, live)
	}
	before, _ := store.Current(dnsbl.ManifestID)
	if ended, err := expireUnlocks(store, nil, now); ended || err != nil {
		t.Errorf("a check with nothing past due = %t, %v; want nothing ended", ended, err)
	}
	if after, _ := store.Current(dnsbl.ManifestID); after.Generation != before.Generation {
		t.Errorf("a check with nothing past due moved the manifest from generation %d to %d", before.Generation, after.Generation)
	}
}

// Scenario: while an Update runs the check ends nothing (the Update's build ends what expired), and the next one does.
func TestExpireUnlocksWaitsOutARunningUpdate(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	store := unlockStore(t, dnsbl.Unlock{Domain: "past.example", Type: "DNSBL", Expires: now.Unix() - 60})
	release, running := make(chan struct{}), make(chan struct{})
	gate := update.New(filepath.Join(t.TempDir(), "update.log"), func(context.Context, update.Request, *os.File) (update.Result, error) {
		close(running)
		<-release
		return update.Result{}, nil
	}, nil)
	if err := gate.Start(update.Request{}, nil); err != nil {
		t.Fatal(err)
	}
	<-running

	if ended, err := expireUnlocks(store, gate, now); ended || err != nil {
		t.Errorf("a check during an Update = %t, %v; want nothing ended and no error", ended, err)
	}
	if got, _ := dnsbl.Unlocks(store); len(got) != 1 {
		t.Errorf("during the Update the store holds %v, want the unlock left to the Update", got)
	}
	close(release)
	waitFor(t, func() bool {
		ended, err := expireUnlocks(store, gate, now)
		return ended && err == nil
	})
	if got, _ := dnsbl.Unlocks(store); len(got) != 0 {
		t.Errorf("after the Update the check left %v", got)
	}
}

// Each wait is exactly the distance to the next Unix minute, and f gets that boundary.
func TestRunEveryMinuteCallsAtEachMinuteBoundary(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cur := time.Unix(1_899_999_975, 0) // 15 s past a minute
	var waits []time.Duration
	var got []time.Time
	runEveryMinute(ctx, func() time.Time { return cur }, func(d time.Duration) <-chan time.Time {
		waits = append(waits, d)
		if len(waits) > 2 {
			cancel()
			return nil
		}
		cur = cur.Add(d)
		ch := make(chan time.Time, 1)
		ch <- cur
		return ch
	}, func(b time.Time) { got = append(got, b) })
	if want := []time.Duration{45 * time.Second, time.Minute, time.Minute}; !reflect.DeepEqual(waits, want) {
		t.Errorf("waits = %v, want %v", waits, want)
	}
	if want := []time.Time{time.Unix(1_900_000_020, 0), time.Unix(1_900_000_080, 0)}; !reflect.DeepEqual(got, want) {
		t.Errorf("boundaries = %v, want %v", got, want)
	}
}

// Scenario: a running Core ends an unlock at its expiry, and pfB-DNS blocks the name again.
//
// GIVEN Core hosting pfB-DNS and a domain unlocked until a minute from now
// WHEN the clock passes the expiry and the minute's check runs
// THEN the manifest holds no unlock and pfB-DNS blocks the domain.
func TestATemporaryUnlockEndsAtItsExpiryAndTheDomainIsBlockedAgain(t *testing.T) {
	var now atomic.Int64
	now.Store(time.Now().Unix())
	minute := make(chan time.Time)
	oldNow, oldAfter := clockNow, clockAfter
	t.Cleanup(func() { clockNow, clockAfter = oldNow, oldAfter })
	clockNow = func() time.Time { return time.Unix(now.Load(), 0) }
	clockAfter = func(time.Duration) <-chan time.Time { return minute }

	dir := scratchDir(t)
	set := blockingSet("locked.example")
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), set)
	storeDir := filepath.Join(dir, "store")
	if _, err := dnsbl.Publish(resources.Open(storeDir), set); err != nil {
		t.Fatal(err)
	}
	h := startDNSCore(t, dir, nil, "--resource-dir", storeDir)
	expires := now.Load() + 60
	wantJSON(t, h.post("SetTemporaryUnlocks", `{"requestId":"un1","unlocks":[{"domain":"locked.example","type":"DNSBL","expires":`+
		strconv.FormatInt(expires, 10)+`}]}`), 200, `{}`)
	waitFor(t, func() bool { return h.forwarded("locked.example") })

	now.Store(expires)
	select {
	case minute <- time.Unix(expires, 0):
	case <-time.After(watchdog):
		t.Fatalf("STUCK: the minute check took no tick within the %v watchdog", watchdog)
	}
	waitFor(t, func() bool { return h.blocked("locked.example") })
	if got, err := dnsbl.Unlocks(resources.Open(storeDir)); err != nil || len(got) != 0 {
		t.Errorf("after the expiry the manifest unlocks %v (%v), want none", got, err)
	}
}

// Scenario: a Core that starts after an unlock's expiry never serves it, before any minute's check, and the snapshot a build
// writes from a set with unlocks bakes none in (pfB-DNS overlays the live ones).
//
// GIVEN a manifest and a snapshot written from one set, which unlocks live.example until a minute from now and past.example
// until a minute ago
// WHEN Core starts, with no minute boundary reached
// THEN live.example resolves and past.example stays blocked.
func TestACoreStartedAfterAnExpiryNeverServesTheEndedUnlock(t *testing.T) {
	var now atomic.Int64
	now.Store(time.Now().Unix())
	oldNow, oldAfter := clockNow, clockAfter
	t.Cleanup(func() { clockNow, clockAfter = oldNow, oldAfter })
	clockNow = func() time.Time { return time.Unix(now.Load(), 0) }
	clockAfter = func(time.Duration) <-chan time.Time { return nil } // no minute's check runs

	dir := scratchDir(t)
	set := blockingSet("live.example", "past.example")
	set.Unlock = []dnsbl.Unlock{{Domain: "live.example", Type: "DNSBL", Expires: now.Load() + 60},
		{Domain: "past.example", Type: "DNSBL", Expires: now.Load() - 60}}
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), set)
	storeDir := filepath.Join(dir, "store")
	if _, err := dnsbl.Publish(resources.Open(storeDir), set); err != nil {
		t.Fatal(err)
	}
	h := startDNSCore(t, dir, nil, "--resource-dir", storeDir)
	waitFor(t, func() bool { return h.forwarded("live.example") })
	if !h.blocked("past.example") {
		t.Errorf("past.example, unlocked until before Core started, is not blocked: %v", h.ask("past.example", dnsmessage.TypeA))
	}
}

// Scenario: an Update that ends unlocks just before the check is admitted is not undone by the check.
//
// GIVEN a past-due and an unexpired unlock
// WHEN an Update's build (whose whitelist covers the unexpired one) publishes without both after the check read the
// manifest but before the gate admits the check
// THEN the check brings neither back.
func TestExpireUnlocksKeepsWhatAnUpdateEndedBeforeItsAdmission(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	store := unlockStore(t,
		dnsbl.Unlock{Domain: "past.example", Type: "DNSBL", Expires: now.Unix()},
		dnsbl.Unlock{Domain: "live.example", Type: "DNSBL", Expires: now.Unix() + 60})
	gate := update.New(filepath.Join(t.TempDir(), "update.log"), nil, nil)
	gate.Admit = func(string) (*update.Admission, error) {
		// the Update that held the gate until now published its build without the unlocks
		_, _, err := dnsbl.SetUnlocks(store, nil)
		return nil, err
	}

	if _, err := expireUnlocks(store, gate, now); err != nil {
		t.Fatalf("expireUnlocks: %v", err)
	}
	if got, err := dnsbl.Unlocks(store); err != nil || len(got) != 0 {
		t.Errorf("after the check Unlocks = %v, %v; want none: the check brought back what the Update ended", got, err)
	}
}

// Scenario: a check whose write fails still tells pfB-DNS to read the unlocks again, since a store can make the new
// manifest visible before it reports the error; the next minute finds nothing to end and would never tell it.
func TestExpireUnlocksAsksForARereadAfterAFailedWrite(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into a read-only folder")
	}
	now := time.Unix(1_900_000_000, 0)
	dir := t.TempDir()
	store := resources.Open(dir)
	if _, err := dnsbl.Publish(store, dnsbl.Set{Unlock: []dnsbl.Unlock{{Domain: "past.example", Type: "DNSBL", Expires: now.Unix()}}}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })

	reread, err := expireUnlocks(store, nil, now)
	if err == nil {
		t.Fatal("expireUnlocks wrote into a read-only store")
	}
	if !reread {
		t.Errorf("expireUnlocks = false, %v; want true: pfB-DNS must read the unlocks again after a write was tried", err)
	}
}

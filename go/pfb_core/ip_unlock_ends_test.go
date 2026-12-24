package main

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// issue #5812: unlocks of one address that end together put it back into each table once.

// fromTables is 192.0.2.1 unlocked from each of tables until end.
func fromTables(end time.Time, tables ...string) []update.IPHole {
	var out []update.IPHole
	for _, table := range tables {
		out = append(out, hole("192.0.2.1", table, end))
	}
	return out
}

// Scenario: the end of an address's unlocks from several tables puts it back into each table once, by a Lock and by the expiry.
//
// GIVEN 192.0.2.1 unlocked from two Deny and two Native tables with one end
// WHEN the page locks it, or the end comes
// THEN the Outpost restores those four and the Deny aggregate once each, and Core holds no unlock.
func TestTheEndOfSeveralUnlocksRestoresEachTableOnce(t *testing.T) {
	for _, by := range []string{"a Lock", "the expiry"} {
		t.Run(by, func(t *testing.T) {
			now := time.Unix(time.Now().Unix(), 0)
			clk := useWallClock(t, now)
			store := tablesStore(t)
			tables := &fakeTables{}
			h, l := newHoles(t, store, nil, tables, t.TempDir())
			end := now.Add(time.Minute)
			all := []string{"pfB_Abuse_v4", "pfB_Spam_v4", "pfB_Own_v4", "pfB_Other_v4"}
			if _, err := h.set(ipUnlockRequest{Unlocks: fromTables(end, all...)}); err != nil {
				t.Fatal(err)
			}
			n := len(tables.did())
			if by == "a Lock" {
				if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{}}); err != nil {
					t.Fatal(err)
				}
			} else {
				clk.set(end)
				waitFor(t, func() bool { return len(ledgerHolds(t, l)) == 0 }) // every row's undo has run
			}
			ran(t, tables, n, "restore", append(all, "pfB_Deny_Aggregated_v4")...)
			if got := storedHoles(t, store); len(got) != 0 {
				t.Errorf("Core holds %v, want nothing", got)
			}
		})
	}
}

// Scenario: rows of one address with different ends: the first end restores what no later one lifts, the last one the rest.
func TestUnlocksWithDifferentEndsRestoreEachTableOnce(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	clk := useWallClock(t, now)
	tables := &fakeTables{}
	h, l := newHoles(t, tablesStore(t), nil, tables, t.TempDir())
	first, last := now.Add(time.Minute), now.Add(time.Hour)
	if _, err := h.set(ipUnlockRequest{Unlocks: append(fromTables(first, "pfB_Own_v4", "pfB_Abuse_v4"),
		fromTables(last, "pfB_Other_v4", "pfB_Spam_v4")...)}); err != nil {
		t.Fatal(err)
	}
	n := len(tables.did())
	clk.set(first)
	waitFor(t, func() bool { return len(ledgerHolds(t, l)) == 2 })
	ran(t, tables, n, "restore", "pfB_Own_v4")
	n = len(tables.did())
	clk.set(last)
	waitFor(t, func() bool { return len(ledgerHolds(t, l)) == 0 })
	ran(t, tables, n, "restore", "pfB_Other_v4", "pfB_Abuse_v4", "pfB_Spam_v4", "pfB_Deny_Aggregated_v4")
}

// Scenario: one table that cannot be restored at the expiry keeps its own unlock alone, and every other table is blocked at once.
//
// GIVEN 192.0.2.1 unlocked from two Native tables with one end
// WHEN the end comes and the Outpost cannot restore one of the two
// THEN the other and the Deny tables are restored, and Core holds the failed one's unlock
// WHEN its undo is tried again and succeeds THEN Core holds none.
func TestOneFailedRestoreAtTheExpiryKeepsItsOwnUnlockAlone(t *testing.T) {
	for _, failing := range []string{"pfB_Own_v4", "pfB_Other_v4"} {
		t.Run(failing, func(t *testing.T) {
			now := time.Unix(time.Now().Unix(), 0)
			clk := useWallClock(t, now)
			store := tablesStore(t)
			tables := &fakeTables{}
			h := newIPHoles(store, filepath.Join(t.TempDir(), "ip-unlocks.pending"), t.Logf)
			fail := true // read and written by the ledger's undos, one at a time, and by the test between them
			h.job = func(op, table, address string) error {
				tables.mu.Lock()
				failed := fail && op == "restore" && table == failing
				tables.mu.Unlock()
				if failed {
					return errors.New("pfctl failed")
				}
				return tables.job(op, table, address)
			}
			startHoles(t, h, store)
			end := now.Add(time.Minute)
			if _, err := h.set(ipUnlockRequest{Unlocks: fromTables(end, "pfB_Own_v4", "pfB_Other_v4")}); err != nil {
				t.Fatal(err)
			}
			clk.set(end)
			retryAt := end.Add(undoRetryMin)
			waitFor(t, func() bool { return clk.waitsFor(retryAt) && len(ledgerHolds(t, h.temp)) == 1 })
			if got := storedHoles(t, store); !slices.Equal(got, fromTables(end, failing)) {
				t.Errorf("Core holds %v, want the unlock from %s alone", got, failing)
			}
			for _, table := range []string{"pfB_Own_v4", "pfB_Other_v4", "pfB_Abuse_v4", "pfB_Spam_v4", "pfB_Deny_Aggregated_v4"} {
				if got := slices.Contains(tables.did(), "restore "+table+" 192.0.2.1"); got != (table != failing) {
					t.Errorf("%s restored = %v", table, got)
				}
			}
			tables.mu.Lock()
			fail = false
			tables.mu.Unlock()
			clk.set(retryAt)
			waitFor(t, func() bool { return len(storedHoles(t, store)) == 0 })
			if !slices.Contains(tables.did(), "restore "+failing+" 192.0.2.1") {
				t.Errorf("the Outpost ran %q, want %s restored", tables.did(), failing)
			}
		})
	}
}

// Scenario: a Lock of several unlocks of an address asks for each table once, also when one of them cannot be restored.
func TestALockOfSeveralUnlocksAsksForEachTableOnceWhenOneFails(t *testing.T) {
	for _, failing := range []string{"pfB_Own_v4", "pfB_Other_v4", "pfB_Spam_v4"} {
		t.Run(failing, func(t *testing.T) {
			now := time.Unix(time.Now().Unix(), 0)
			useWallClock(t, now)
			store := tablesStore(t)
			tables := &fakeTables{} // every job asked for, the failed one too
			h := newIPHoles(store, filepath.Join(t.TempDir(), "ip-unlocks.pending"), t.Logf)
			h.job = func(op, table, address string) error {
				_ = tables.job(op, table, address)
				if op == "restore" && table == failing {
					return errors.New("pfctl failed")
				}
				return nil
			}
			startHoles(t, h, store)
			if _, err := h.set(ipUnlockRequest{Unlocks: fromTables(now.Add(time.Hour), "pfB_Own_v4", "pfB_Other_v4")}); err != nil {
				t.Fatal(err)
			}
			n := len(tables.did())
			if _, err := h.set(ipUnlockRequest{}); err == nil {
				t.Error("the Lock = nil, want the failed put-back")
			}
			ran(t, tables, n, "restore", "pfB_Own_v4", "pfB_Other_v4", "pfB_Abuse_v4", "pfB_Spam_v4", "pfB_Deny_Aggregated_v4")
			if got := storedHoles(t, store); len(got) != 1 {
				t.Errorf("Core holds %v, want the one whose table failed", got)
			}
		})
	}
}

// Scenario: a Lock restores the tables an expired unlock of the address failed to give back, or says that they are open.
//
// GIVEN an unlock of 192.0.2.1 from pfB_Abuse_v4 that ended while the Outpost could restore no table, and one from pfB_Spam_v4 since
// WHEN the page locks 192.0.2.1 THEN the Lock fails, and Core holds the second unlock
// WHEN the Outpost can restore them and the page locks it again THEN each table is restored.
func TestALockDoesNotPassOverWhatAnExpiredUnlockFailedToRestore(t *testing.T) {
	clk := useWallClock(t, unlockTime)
	store := tablesStore(t)
	tables := &fakeTables{fail: errors.New("pfctl failed"), failOn: "restore"}
	c := startUnlocksCore(t, clk, store, tables, t.TempDir())
	end := unlockTime.Add(time.Minute)
	if _, err := c.set(ipUnlockRequest{Unlocks: fromTables(end, "pfB_Abuse_v4")}); err != nil {
		t.Fatal(err)
	}
	clk.set(end)
	waitFor(t, func() bool { return clk.waitsFor(end.Add(undoRetryMin)) }) // its undo has failed
	second := fromTables(end.Add(time.Hour), "pfB_Spam_v4")
	if _, err := c.set(ipUnlockRequest{Unlocks: second}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.set(ipUnlockRequest{}); err == nil {
		t.Error("the Lock = nil, with every table open")
	}
	if got := storedHoles(t, store); !slices.Contains(got, second[0]) {
		t.Errorf("Core holds %v, want the unlock from pfB_Spam_v4 among them", got)
	}
	tables.failWith(nil)
	n := len(tables.did())
	if _, err := c.set(ipUnlockRequest{}); err != nil {
		t.Errorf("the second Lock = %v", err)
	}
	ran(t, tables, n, "restore", denyTables()...)
}

// Scenario: a Deny table that cannot be restored at the expiry of several unlocks is asked for once, and one unlock stays held for it.
func TestAFailedDenyTableIsAskedForOnceAtTheExpiryOfSeveralUnlocks(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	clk := useWallClock(t, now)
	store := tablesStore(t)
	tables := &fakeTables{} // every job asked for, the failed one too
	h := newIPHoles(store, filepath.Join(t.TempDir(), "ip-unlocks.pending"), t.Logf)
	h.job = func(op, table, address string) error {
		_ = tables.job(op, table, address)
		if op == "restore" && table == "pfB_Spam_v4" {
			return errors.New("pfctl failed")
		}
		return nil
	}
	startHoles(t, h, store)
	end := now.Add(time.Minute)
	if _, err := h.set(ipUnlockRequest{Unlocks: fromTables(end, "pfB_Own_v4", "pfB_Other_v4")}); err != nil {
		t.Fatal(err)
	}
	n := len(tables.did())
	clk.set(end)
	waitFor(t, func() bool { return clk.waitsFor(end.Add(undoRetryMin)) && len(ledgerHolds(t, h.temp)) == 1 })
	ran(t, tables, n, "restore", "pfB_Own_v4", "pfB_Other_v4", "pfB_Abuse_v4", "pfB_Spam_v4", "pfB_Deny_Aggregated_v4")
	if got := storedHoles(t, store); len(got) != 1 {
		t.Errorf("Core holds %v, want one unlock for the failed table", got)
	}
}

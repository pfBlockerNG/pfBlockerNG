package main

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// issue #5811: an unlock whose punch failed in a table that still blocks its address is no carried out one when it is sent again.

// Scenario: an unlock that not every table took is punched again when a Set names it again, until every table takes it.
//
// GIVEN an Outpost that cannot change pfB_Spam_v4, or no table at all, and 192.0.2.1 unlocked from pfB_Abuse_v4 with an error
// WHEN the page sends the unlock again, with the same end or a later one
// THEN the Set fails again
// WHEN the Outpost can change every table and the page sends it once more
// THEN the Set is carried out and pfB_Spam_v4 is punched
// WHEN the page sends it yet again THEN the Outpost is asked nothing.
func TestAnUnlockNotEveryTableTookIsPunchedWhenSentAgain(t *testing.T) {
	for name, c := range map[string]struct {
		all   bool // no job succeeds, the put-back neither
		later time.Duration
	}{"one table fails": {}, "one table fails, a later end": {later: time.Minute}, "every job fails": {all: true}} {
		t.Run(name, func(t *testing.T) {
			now := time.Unix(time.Now().Unix(), 0)
			useWallClock(t, now)
			store := tablesStore(t)
			tables := &fakeTables{}
			h := newIPHoles(store, filepath.Join(t.TempDir(), "ip-unlocks.pending"), t.Logf)
			failing := true // written between Sets: the worker runs jobs only during one
			h.job = func(op, table, address string) error {
				tables.mu.Lock()
				fail := failing && (c.all || op == "punch" && table == "pfB_Spam_v4")
				tables.mu.Unlock()
				if fail {
					return errors.New("pfctl failed")
				}
				return tables.job(op, table, address)
			}
			startHoles(t, h, store)
			end := now.Add(time.Hour)
			set := func() error {
				_, err := h.set(ipUnlockRequest{Unlocks: fromTables(end, "pfB_Abuse_v4")})
				return err
			}
			if err := set(); err == nil {
				t.Fatal("the first Set = nil, want the failed punch")
			}
			if got := storedHoles(t, store); !slices.Equal(got, fromTables(end, "pfB_Abuse_v4")) {
				t.Fatalf("Core holds %v, want the unlock", got)
			}
			end = end.Add(c.later)
			if err := set(); err == nil {
				t.Error("the unlock sent again = nil while a table still blocks the address")
			}
			tables.mu.Lock()
			failing = false
			tables.mu.Unlock()
			if err := set(); err != nil {
				t.Errorf("the unlock sent once every table can change = %v", err)
			}
			got := tables.did()
			if !slices.Contains(got, "punch pfB_Spam_v4 192.0.2.1") {
				t.Errorf("the Outpost ran %q, want pfB_Spam_v4 punched", got)
			}
			if err := set(); err != nil || len(tables.did()) != len(got) {
				t.Errorf("the unlock sent after that = %v, and the Outpost ran %q", err, tables.did()[len(got):])
			}
		})
	}
}

// Scenario: such an unlock does not have a Set about another address refused, though the lists have changed since.
func TestAnUnlockNotEveryTableTookDoesNotRefuseASet(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := tablesStore(t)
	tables := &fakeTables{}
	h := newIPHoles(store, filepath.Join(t.TempDir(), "ip-unlocks.pending"), t.Logf)
	h.job = func(op, table, address string) error {
		if table == "pfB_Spam_v4" {
			return errors.New("pfctl failed")
		}
		return tables.job(op, table, address)
	}
	startHoles(t, h, store)
	held := fromTables(now.Add(time.Hour), "pfB_Abuse_v4")
	if _, err := h.set(ipUnlockRequest{Unlocks: held}); err == nil {
		t.Fatal("the first Set = nil, want the failed punch")
	}
	for _, id := range []string{"ip-set/Abuse/ipv4", "ip-set/Spam/ipv4", "ip-aggregate/deny/ipv4"} {
		dropFrom(t, store, id)
	}
	other := hole("198.51.100.7", "pfB_Clean_v4", now.Add(time.Hour))
	if _, err := h.set(ipUnlockRequest{Unlocks: append(held, other)}); err != nil {
		t.Errorf("the Set = %v, want it carried out", err)
	}
	if got := storedHoles(t, store); !slices.Contains(got, held[0]) || !slices.Contains(got, other) {
		t.Errorf("Core holds %v, want both unlocks", got)
	}
}

// Scenario: an unlock whose Lock failed partway is punched again when a Set names it again: the Lock put its address back into some
// tables.
//
// GIVEN 192.0.2.1 unlocked, and a Lock that restored every table but pfB_Spam_v4, so that Core still holds the unlock
// WHEN the page sends the unlock again
// THEN every table that blocks the address is punched
// WHEN the page sends it once more THEN the Outpost is asked nothing.
func TestAnUnlockWhoseLockFailedPartwayIsPunchedWhenSentAgain(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := tablesStore(t)
	tables := &fakeTables{}
	h := newIPHoles(store, filepath.Join(t.TempDir(), "ip-unlocks.pending"), t.Logf)
	h.job = func(op, table, address string) error {
		if op == "restore" && table == "pfB_Spam_v4" {
			return errors.New("pfctl failed")
		}
		return tables.job(op, table, address)
	}
	startHoles(t, h, store)
	unlock := ipUnlockRequest{Unlocks: fromTables(now.Add(time.Hour), "pfB_Abuse_v4")}
	if _, err := h.set(unlock); err != nil {
		t.Fatal(err)
	}
	if _, err := h.set(ipUnlockRequest{}); err == nil {
		t.Fatal("the Lock = nil, want the failed put-back")
	}
	if got := storedHoles(t, store); !slices.Equal(got, unlock.Unlocks) {
		t.Fatalf("Core holds %v, want the unlock", got)
	}
	n := len(tables.did())
	if _, err := h.set(unlock); err != nil {
		t.Errorf("the unlock sent again = %v", err)
	}
	ran(t, tables, n, "punch", "pfB_Abuse_v4", "pfB_Spam_v4", "pfB_Deny_Aggregated_v4")
	n = len(tables.did())
	if _, err := h.set(unlock); err != nil {
		t.Errorf("the unlock sent once more = %v", err)
	}
	ran(t, tables, n, "punch")
}

// Scenario: Core forgets a failed punch once its unlock is no longer held, at the next Set.
func TestCoreForgetsAFailedPunchOfAnUnlockItNoLongerHolds(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := tablesStore(t)
	h := newIPHoles(store, filepath.Join(t.TempDir(), "ip-unlocks.pending"), t.Logf)
	h.job = func(op, table, _ string) error {
		if op == "punch" && table == "pfB_Spam_v4" {
			return errors.New("pfctl failed")
		}
		return nil
	}
	startHoles(t, h, store)
	remembered := func() int {
		h.mu.Lock()
		defer h.mu.Unlock()
		return len(h.unpunched)
	}
	if _, err := h.set(ipUnlockRequest{Unlocks: fromTables(now.Add(time.Hour), "pfB_Abuse_v4")}); err == nil || remembered() != 1 {
		t.Fatalf("set = %v and Core remembers %d failed punches, want the failure and one", err, remembered())
	}
	for range 2 { // the Lock drops the unlock, the Set after it finds it gone
		if _, err := h.set(ipUnlockRequest{}); err != nil {
			t.Fatal(err)
		}
	}
	if got := remembered(); got != 0 {
		t.Errorf("Core remembers %d failed punches, want none", got)
	}
}

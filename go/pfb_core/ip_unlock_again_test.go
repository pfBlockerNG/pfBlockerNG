package main

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// issue #5811: an unlock whose punch failed in a table that still blocks its address is punched again when the user unlocks it
// again, which gives it another end. The page sends every other unlock back as Core holds it, with each click: that asks nothing.

// Scenario: an unlock that not every table took is punched again when a Set gives it another end, until every table takes it.
//
// GIVEN an Outpost that cannot change pfB_Spam_v4, or no table at all, and 192.0.2.1 unlocked from pfB_Abuse_v4 with an error
// WHEN the page gives the unlock a later end, or an earlier one
// THEN the Set fails again
// WHEN the Outpost can change every table and the page sends it with yet another end
// THEN the Set is carried out and pfB_Spam_v4 is punched
// WHEN the page gives it another end once more THEN the Outpost is asked nothing.
func TestAnUnlockNotEveryTableTookIsPunchedWhenGivenAnotherEnd(t *testing.T) {
	for name, c := range map[string]struct {
		all  bool // no job succeeds, the put-back neither
		step time.Duration
	}{"one table fails": {step: time.Minute}, "one table fails, earlier ends": {step: -time.Minute}, "every job fails": {all: true, step: time.Minute}} {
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
				end = end.Add(c.step)
				_, err := h.set(ipUnlockRequest{Unlocks: fromTables(end, "pfB_Abuse_v4")})
				return err
			}
			if err := set(); err == nil {
				t.Fatal("the first Set = nil, want the failed punch")
			}
			if got := storedHoles(t, store); !slices.Equal(got, fromTables(end, "pfB_Abuse_v4")) {
				t.Fatalf("Core holds %v, want the unlock", got)
			}
			if err := set(); err == nil {
				t.Error("the unlock with another end = nil while a table still blocks the address")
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

// Scenario: a Set about another address, which sends such an unlock back as Core holds it, asks nothing for it and does not fail.
//
// GIVEN 192.0.2.1 held unlocked though pfB_Spam_v4 did not take its punch, or did not get it back at a Lock, and still fails
// WHEN the page unlocks 198.51.100.7, with or without an Update between that left 192.0.2.1 out of every set
// THEN the Set is carried out, 198.51.100.7 alone is punched, and Core holds both unlocks.
func TestAnUnlockATableFailedForAsksNothingWhenSentBackAsHeld(t *testing.T) {
	for name, c := range map[string]struct {
		op      string
		dropped bool
	}{"a failed punch": {op: "punch"}, "a failed Lock": {op: "restore"}, "a failed punch, then no table holds it": {op: "punch", dropped: true}} {
		t.Run(name, func(t *testing.T) {
			now := time.Unix(time.Now().Unix(), 0)
			useWallClock(t, now)
			store := tablesStore(t)
			tables := &fakeTables{}
			h := newIPHoles(store, filepath.Join(t.TempDir(), "ip-unlocks.pending"), t.Logf)
			h.job = func(op, table, address string) error {
				if op == c.op && table == "pfB_Spam_v4" {
					return errors.New("pfctl failed")
				}
				return tables.job(op, table, address)
			}
			startHoles(t, h, store)
			held := fromTables(now.Add(time.Hour), "pfB_Abuse_v4")
			_, err := h.set(ipUnlockRequest{Unlocks: held})
			if c.op == "restore" && err == nil {
				_, err = h.set(ipUnlockRequest{})
			}
			if err == nil {
				t.Fatalf("the %s did not fail", c.op)
			}
			if c.op == "restore" && !strings.Contains(err.Error(), "Core keeps the unlock until it ends or the address is blocked again") {
				t.Errorf("the failed Lock says %q, want how long the unlock is kept", err)
			}
			if c.dropped {
				for _, id := range []string{"ip-set/Abuse/ipv4", "ip-set/Spam/ipv4", "ip-aggregate/deny/ipv4"} {
					dropFrom(t, store, id)
				}
			}
			n := len(tables.did())
			other := hole("198.51.100.7", "pfB_Clean_v4", now.Add(time.Hour))
			if _, err := h.set(ipUnlockRequest{Unlocks: append(held, other)}); err != nil {
				t.Errorf("the Set = %v, want it carried out", err)
			}
			if got := tables.did()[n:]; !slices.Equal(got, []string{"punch pfB_Clean_v4 198.51.100.7"}) {
				t.Errorf("the Outpost ran %q, want 198.51.100.7 alone punched", got)
			}
			if got := storedHoles(t, store); !slices.Contains(got, held[0]) || !slices.Contains(got, other) {
				t.Errorf("Core holds %v, want both unlocks", got)
			}
		})
	}
}

// Scenario: the punch of a queued Set is not lost when a later Set sends its unlock back as it is.
//
// GIVEN 192.0.2.1 held unlocked though every table failed, and the page's Unlock of it that a busy Outpost made Core queue
// WHEN the page unlocks 198.51.100.7, sending the first back as it read it, and the Outpost is free again
// THEN both are punched.
func TestAQueuedPunchOutlivesASetAboutAnotherAddress(t *testing.T) {
	clk := useWallClock(t, unlockTime)
	tables := &fakeTables{fail: errors.New("pfctl failed")}
	c := startUnlocksCore(t, clk, tablesStore(t), tables, t.TempDir())
	if _, err := c.set(ipUnlockRequest{Unlocks: fromTables(unlockTime.Add(time.Hour), "pfB_Abuse_v4")}); err == nil {
		t.Fatal("the first Set = nil, want the failed punch")
	}
	tables.failWith(errIPHoleBusy)
	again := fromTables(unlockTime.Add(2*time.Hour), "pfB_Abuse_v4")
	c.queue(again...)
	c.queue(append(again, hole("198.51.100.7", "pfB_Clean_v4", unlockTime.Add(time.Hour)))...)
	tables.failWith(nil)
	clk.set(clk.Now().Add(undoRetryMax))
	waitRuns(t, tables, 4)
	want := []string{"punch pfB_Clean_v4 198.51.100.7"}
	for _, table := range denyTables() {
		want = append(want, "punch "+table+" 192.0.2.1")
	}
	got := tables.did()
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("the Outpost ran %q, want %q", got, want)
	}
}

// Scenario: an unlock whose Lock failed partway is punched again when a Set gives it another end: the Lock put its address back into some
// tables.
//
// GIVEN 192.0.2.1 unlocked, and a Lock that restored every table but pfB_Spam_v4, so that Core still holds the unlock
// WHEN the page unlocks the address again
// THEN every table that blocks the address is punched
// WHEN the page unlocks it once more THEN the Outpost is asked nothing.
func TestAnUnlockWhoseLockFailedPartwayIsPunchedWhenUnlockedAgain(t *testing.T) {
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
	unlock := func(end time.Duration) ipUnlockRequest {
		return ipUnlockRequest{Unlocks: fromTables(now.Add(end), "pfB_Abuse_v4")}
	}
	if _, err := h.set(unlock(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := h.set(ipUnlockRequest{}); err == nil {
		t.Fatal("the Lock = nil, want the failed put-back")
	}
	if got := storedHoles(t, store); !slices.Equal(got, unlock(time.Hour).Unlocks) {
		t.Fatalf("Core holds %v, want the unlock", got)
	}
	n := len(tables.did())
	if _, err := h.set(unlock(2 * time.Hour)); err != nil {
		t.Errorf("the unlock sent again = %v", err)
	}
	ran(t, tables, n, "punch", "pfB_Abuse_v4", "pfB_Spam_v4", "pfB_Deny_Aggregated_v4")
	n = len(tables.did())
	if _, err := h.set(unlock(3 * time.Hour)); err != nil {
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

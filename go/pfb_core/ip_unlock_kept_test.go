package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// issue #4716 (owner, 2026-12-15): an unlock lifts what a suppression would, the rows of feeds. A table that also lists the
// address through GeoIP or a Custom Source keeps blocking it, and its set's metadata "kept" names the files of those lists.

// keepIn republishes the set id with a Custom Source that holds 192.0.2.1 and returns the list's file.
func keepIn(t *testing.T, store *resources.Store, id, class string) string {
	t.Helper()
	list := filepath.Join(t.TempDir(), "custom.txt")
	if err := os.WriteFile(list, []byte("192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Publish(id, []string{"192.0.2.0/24"}, map[string]any{"action": "deny", "listClass": class, "kept": []string{list}}); err != nil {
		t.Fatal(err)
	}
	return list
}

// Scenario: an unlock opens no table whose Custom Source or GeoIP holds the address; its end blocks it in every table that holds it,
// since what the lists hold then does not tell what was opened.
//
// GIVEN 192.0.2.1 in the Deny tables Abuse, Spam and the aggregate, and in the Custom Source of Spam's group
// WHEN the page unlocks it from pfB_Abuse_v4, and then locks it
// THEN the Outpost punches Abuse and the aggregate alone, and restores all three.
func TestAnIPUnlockOpensNoTableWhoseCustomListHoldsTheAddress(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := tablesStore(t)
	keepIn(t, store, "ip-set/Spam/ipv4", "deny")
	tables := &fakeTables{}
	h, _ := newHoles(t, store, nil, tables, t.TempDir())
	if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{hole("192.0.2.1", "pfB_Abuse_v4", now.Add(time.Hour))}}); err != nil {
		t.Fatal(err)
	}
	ran(t, tables, 0, "punch", "pfB_Abuse_v4", "pfB_Deny_Aggregated_v4")
	if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{}}); err != nil {
		t.Fatal(err)
	}
	ran(t, tables, 2, "restore", "pfB_Abuse_v4", "pfB_Deny_Aggregated_v4", "pfB_Spam_v4")
}

// Scenario: an unlock from the alert of a table that keeps blocking the address is refused, says why, and changes nothing.
func TestAnIPUnlockFromATableWhoseCustomListHoldsTheAddressIsRefused(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	for _, c := range []struct{ id, class, table string }{{"ip-set/Abuse/ipv4", "deny", "pfB_Abuse_v4"}, {"ip-set/Own/ipv4", "native", "pfB_Own_v4"}} {
		t.Run(c.table, func(t *testing.T) {
			store := tablesStore(t)
			keepIn(t, store, c.id, c.class)
			tables := &fakeTables{}
			h, _ := newHoles(t, store, nil, tables, t.TempDir())
			_, err := ipUnlockMethods(h)["SetTemporaryIPUnlocks"].call(t.Context(), []byte(`{"unlocks":[{"address":"192.0.2.1","table":"`+c.table+
				`","expires":`+strconv.FormatInt(now.Add(time.Hour).Unix(), 10)+`}]}`))
			var refused *apiError
			if !errors.As(err, &refused) || refused.Code != codeConflict || !strings.Contains(refused.Message, "Custom Source") || !strings.Contains(refused.Message, c.table) {
				t.Errorf("the unlock = %v, want %d naming the Custom Source and %s", err, http.StatusConflict, c.table)
			} else if refused.ReasonCode != "ip_unlock_kept" || refused.ReasonParams["address"] != "192.0.2.1" || refused.ReasonParams["table"] != c.table { // issue #6462
				t.Errorf("the unlock = %v with %+v, want ip_unlock_kept with the address and %s", err, refused.Why, c.table)
			}
			if got, held := tables.did(), storedHoles(t, store); len(got) != 0 || len(held) != 0 {
				t.Errorf("the Outpost ran %q and Core holds %v, want nothing changed", got, held)
			}
		})
	}
}

// Scenario: an unlocked table whose Custom Source gets the address during the unlock blocks it again at the end, also when the
// Update that wrote the list did not reload pf, and also when the list cannot be read.
//
// GIVEN 192.0.2.1 unlocked from pfB_Abuse_v4, with Spam punched too
// WHEN Spam's Custom Source gets the address, or becomes unreadable, and the unlock is locked
// THEN the Outpost restores Spam as well.
func TestAnIPUnlocksEndBlocksATableWhoseCustomListGotTheAddress(t *testing.T) {
	for name, unreadable := range map[string]bool{"holds it": false, "is unreadable": true} {
		t.Run(name, func(t *testing.T) {
			now := time.Unix(time.Now().Unix(), 0)
			useWallClock(t, now)
			store := tablesStore(t)
			tables := &fakeTables{}
			h, _ := newHoles(t, store, nil, tables, t.TempDir())
			if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{hole("192.0.2.1", "pfB_Abuse_v4", now.Add(time.Hour))}}); err != nil {
				t.Fatal(err)
			}
			ran(t, tables, 0, "punch", "pfB_Abuse_v4", "pfB_Spam_v4", "pfB_Deny_Aggregated_v4")
			list := keepIn(t, store, "ip-set/Spam/ipv4", "deny")
			if unreadable {
				if err := errors.Join(os.Remove(list), os.Mkdir(list, 0o700)); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{}}); err != nil {
				t.Fatal(err)
			}
			ran(t, tables, 3, "restore", "pfB_Abuse_v4", "pfB_Spam_v4", "pfB_Deny_Aggregated_v4")
		})
	}
}

// Scenario: the Lock of an address unlocked from two Native tables blocks it in the Deny tables also when one Native table's
// put-back fails.
func TestALockOfTwoNativeUnlocksBlocksTheDenyTablesWhenOnePutBackFails(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	for _, failing := range []string{"pfB_Own_v4", "pfB_Other_v4"} {
		t.Run(failing, func(t *testing.T) {
			store := tablesStore(t)
			tables := &fakeTables{}
			h := newIPHoles(store, t.TempDir()+"/ip-unlocks.pending", t.Logf)
			h.job = func(op, table, address string) error {
				if op == "restore" && table == failing {
					return errors.New("pfctl failed")
				}
				return tables.job(op, table, address)
			}
			startHoles(t, h, store)
			if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{hole("192.0.2.1", "pfB_Own_v4", now.Add(time.Hour)),
				hole("192.0.2.1", "pfB_Other_v4", now.Add(time.Hour))}}); err != nil {
				t.Fatal(err)
			}
			if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{}}); err == nil {
				t.Error("the Lock = nil, want the failed put-back reported")
			}
			for _, table := range []string{"pfB_Abuse_v4", "pfB_Spam_v4", "pfB_Deny_Aggregated_v4"} {
				if got := tables.did(); !slices.Contains(got, "restore "+table+" 192.0.2.1") {
					t.Errorf("the Outpost ran %q, want %s restored", got, table)
				}
			}
		})
	}
}

// Scenario: an unlock from a second Native table that cannot be punched is dropped, and the first one keeps the Deny tables open.
func TestASecondNativeUnlockThatFailsIsDroppedAndLeavesTheFirst(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := tablesStore(t)
	tables := &fakeTables{}
	h := newIPHoles(store, t.TempDir()+"/ip-unlocks.pending", t.Logf)
	h.job = func(op, table, address string) error {
		if op == "punch" && table == "pfB_Other_v4" {
			return errors.New("pfctl failed")
		}
		return tables.job(op, table, address)
	}
	startHoles(t, h, store)
	own := hole("192.0.2.1", "pfB_Own_v4", now.Add(time.Hour))
	if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{own}}); err != nil {
		t.Fatal(err)
	}
	n := len(tables.did())
	if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{own, hole("192.0.2.1", "pfB_Other_v4", now.Add(time.Hour))}}); err == nil {
		t.Error("the second unlock = nil, want its failure")
	}
	ran(t, tables, n, "restore", "pfB_Other_v4")
	if got := storedHoles(t, store); !slices.Equal(got, []update.IPHole{own}) {
		t.Errorf("Core holds %v, want the first unlock alone", got)
	}
}

// Scenario: a Core that stops between the tables of one unlock or one Lock asks nothing more of the Outpost, and keeps the Set
// for its next start, which carries it out whole.
func TestAStoppedCoreStopsBetweenTablesAndGoesOnAtItsNextStart(t *testing.T) {
	for _, op := range []string{"punch", "restore"} {
		t.Run(op, func(t *testing.T) {
			now := time.Unix(time.Now().Unix(), 0)
			useWallClock(t, now)
			store := tablesStore(t)
			held := hole("192.0.2.1", "pfB_Abuse_v4", now.Add(time.Hour))
			req := ipUnlockRequest{Unlocks: []update.IPHole{held}}
			if op == "restore" {
				if err := update.SetIPHoles(store, req.Unlocks); err != nil {
					t.Fatal(err)
				}
				req.Unlocks = []update.IPHole{}
			}
			tables := &fakeTables{}
			h, _ := newHoles(t, store, nil, tables, t.TempDir())
			ctx, cancel := context.WithCancel(t.Context())
			h.job = func(op, table, address string) error {
				cancel() // Core stops while the first job runs
				return tables.job(op, table, address)
			}
			if err := h.flush(ctx, req, false); !errors.Is(err, update.ErrStopped) {
				t.Errorf("a stopped flush = %v, want ErrStopped, which keeps the Set", err)
			}
			if got := tables.did(); len(got) != 1 {
				t.Errorf("the Outpost ran %q, want the one job that was running", got)
			}
			if got := storedHoles(t, store); !slices.Equal(got, []update.IPHole{held}) {
				t.Errorf("Core holds %v, want %v until the Set is carried out", got, held)
			}
			h.job = tables.job
			if err := h.flush(t.Context(), ipUnlockRequest{Unlocks: req.Unlocks, Punch: req.Unlocks}, false); err != nil {
				t.Fatal(err)
			}
			for _, table := range []string{"pfB_Abuse_v4", "pfB_Spam_v4", "pfB_Deny_Aggregated_v4"} {
				if got := tables.did(); !slices.Contains(got, op+" "+table+" 192.0.2.1") {
					t.Errorf("the Outpost ran %q, want %s of %s", got, op, table)
				}
			}
		})
	}
}

// Scenario: a Deny set that cannot be read is reported by name, and the others are unlocked.
func TestAnUnreadableDenySetIsNamedAndTheOthersAreUnlocked(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := tablesStore(t)
	unreadable := t.TempDir() // a directory in the list's place: a read of it fails for root too
	if _, err := store.Publish("ip-set/Spam/ipv4", []string{"192.0.2.1"}, map[string]any{"listClass": "deny", "kept": []string{unreadable}}); err != nil {
		t.Fatal(err)
	}
	tables := &fakeTables{}
	h, _ := newHoles(t, store, nil, tables, t.TempDir())
	if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{hole("192.0.2.1", "pfB_Abuse_v4", now.Add(time.Hour))}}); err == nil || !strings.Contains(err.Error(), "pfB_Spam_v4") {
		t.Errorf("set = %v, want the unreadable set named", err)
	}
	ran(t, tables, 0, "punch", "pfB_Abuse_v4", "pfB_Deny_Aggregated_v4")
}

// Scenario: an unlock from a table that dropped the address is refused when the Deny tables hold it through Custom Sources alone.
func TestAnIPUnlockThatWouldOpenNothingIsRefused(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := tablesStore(t)
	for _, id := range []string{"ip-set/Abuse/ipv4", "ip-set/Spam/ipv4", "ip-aggregate/deny/ipv4"} {
		keepIn(t, store, id, "deny")
	}
	tables := &fakeTables{}
	h, _ := newHoles(t, store, nil, tables, t.TempDir())
	_, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{hole("192.0.2.1", "pfB_Clean_v4", now.Add(time.Hour))}})
	if !errors.Is(err, errIPNotBlocked) || len(tables.did()) != 0 || len(storedHoles(t, store)) != 0 {
		t.Errorf("set = %v, the Outpost ran %q, want it refused with nothing changed", err, tables.did())
	}
	_, err = ipUnlockMethods(h)["SetTemporaryIPUnlocks"].call(t.Context(), []byte(`{"unlocks":[{"address":"192.0.2.1","table":"pfB_Clean_v4","expires":`+
		strconv.FormatInt(now.Add(time.Hour).Unix(), 10)+`}]}`))
	var refused *apiError
	if !errors.As(err, &refused) || refused.Code != codeConflict || refused.ReasonCode != "ip_unlock_not_blocked" || refused.ReasonParams["address"] != "192.0.2.1" { // issue #6462
		t.Errorf("the unlock = %+v, want conflict with the reasonCode ip_unlock_not_blocked and the address", err)
	}
}

// Scenario: the retry of a busy Set opens nothing for an unlock that ended meanwhile, also when its put-back fails in one table.
//
// GIVEN an unlock of 192.0.2.1 that ended, which Core still holds, and the Set that a busy Outpost made Core keep with its punch
// WHEN Core tries the Set again and the put-back into pfB_Spam_v4 fails
// THEN the Outpost restores the other tables and punches none.
func TestTheRetryOfAnEndedIPUnlockOpensNothing(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := tablesStore(t)
	ended := hole("192.0.2.1", "pfB_Abuse_v4", now)
	if err := update.SetIPHoles(store, []update.IPHole{ended}); err != nil {
		t.Fatal(err)
	}
	tables := &fakeTables{}
	h := newIPHoles(store, filepath.Join(t.TempDir(), "ip-unlocks.pending"), t.Logf) // no worker: its check as it starts would restore too
	h.temp = newLedger(store, nil, nil, t.Logf)
	h.job = func(op, table, address string) error {
		if op == "restore" && table == "pfB_Spam_v4" {
			return errors.New("pfctl failed")
		}
		return tables.job(op, table, address)
	}
	if err := h.flush(t.Context(), ipUnlockRequest{Unlocks: []update.IPHole{ended}, Punch: []update.IPHole{ended}}, false); err != nil {
		t.Fatal(err)
	}
	ran(t, tables, 0, "restore", "pfB_Abuse_v4", "pfB_Deny_Aggregated_v4")
}

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// issue #4716: an unlock lifts the block of its address in every Deny table that holds it, and in the alert's own table,
// whatever its class. Each of them gets the address back at the end. No other Native, Permit or Match table is changed.

// tablesStore is a store whose Deny sets Abuse (192.0.2.0/24), Spam (192.0.2.1 itself), Clean (another range) and the Deny
// aggregate stand beside a Permit set and two Native sets that hold 192.0.2.1 too.
func tablesStore(t *testing.T) *resources.Store {
	t.Helper()
	store := resources.Open(t.TempDir())
	for _, s := range []struct{ id, class, row string }{
		{"ip-set/Abuse/ipv4", "deny", "192.0.2.0/24"},
		{"ip-set/Spam/ipv4", "deny", "192.0.2.1"},
		{"ip-set/Clean/ipv4", "deny", "198.51.100.0/24"},
		{"ip-set/Six/ipv6", "deny", "2001:db8::/64"},
		{"ip-aggregate/deny/ipv4", "deny", "192.0.2.0/23"},
		{"ip-set/Allow/ipv4", "permit", "192.0.2.1"},
		{"ip-set/Watch/ipv4", "match", "192.0.2.1"},
		{"ip-set/Own/ipv4", "native", "192.0.2.1"},
		{"ip-set/Other/ipv4", "native", "192.0.2.1"},
	} {
		if _, err := store.Publish(s.id, []string{s.row}, map[string]any{"action": "alias_only", "listClass": s.class}); err != nil {
			t.Fatal(err)
		}
	}
	return store
}

// startHoles starts h, whose job the test set, with its ledger until the test ends.
func startHoles(t *testing.T, h *ipHoles, store *resources.Store) {
	t.Helper()
	l := newLedger(store, nil, map[string]func(tempAction) error{ipUnlockKind: h.undo}, t.Logf)
	h.temp = l
	ctx, cancel := context.WithCancel(context.Background())
	l.start(ctx)
	h.start(ctx)
	t.Cleanup(func() { cancel(); h.close(); l.close() })
}

// ran fails t unless the Outpost's runs from the from-th on are op on each of tables for 192.0.2.1, in any order.
func ran(t *testing.T, tables *fakeTables, from int, op string, want ...string) {
	t.Helper()
	all := tables.did()
	got := slices.Clone(all[min(from, len(all)):])
	for i, table := range want {
		want[i] = op + " " + table + " 192.0.2.1"
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("the Outpost ran %q, want %q", got, want)
	}
}

// Scenario: an unlock from one Deny table's alert lifts the block in every Deny table, and its end puts each back.
//
// GIVEN 192.0.2.1 in the Deny tables Abuse (a range) and Spam, in the Deny aggregate, and in Permit, Match and Native tables
// WHEN the page unlocks it from pfB_Abuse_v4 for a minute
// THEN the Outpost punches the three Deny tables that hold it, and no other table
// WHEN an Update during the unlock brings it into the Deny table Clean and drops it from Spam, and the minute ends
// THEN the Outpost puts it back into Abuse, the aggregate and Clean, and Core holds no unlock.
func TestAnIPUnlockLiftsTheBlockInEveryDenyTableUntilItsEnd(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	clk := useWallClock(t, now)
	store := tablesStore(t)
	tables := &fakeTables{}
	h, _ := newHoles(t, store, nil, tables, t.TempDir())
	exp := now.Add(time.Minute)
	if queued, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{hole("192.0.2.1", "pfB_Abuse_v4", exp)}}); err != nil || queued {
		t.Fatalf("set = %v, %v; want it carried out", queued, err)
	}
	ran(t, tables, 0, "punch", "pfB_Abuse_v4", "pfB_Spam_v4", "pfB_Deny_Aggregated_v4")

	if _, err := store.Publish("ip-set/Clean/ipv4", []string{"198.51.100.0/24"},
		map[string]any{"action": "deny", "listClass": "deny", "unlocked": []string{"192.0.2.1"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Publish("ip-set/Spam/ipv4", []string{"203.0.113.9"}, map[string]any{"action": "deny", "listClass": "deny"}); err != nil {
		t.Fatal(err)
	}
	clk.set(exp)
	waitFor(t, func() bool { return len(storedHoles(t, store)) == 0 })
	ran(t, tables, 3, "restore", "pfB_Abuse_v4", "pfB_Deny_Aggregated_v4", "pfB_Clean_v4")
}

// Scenario: an unlock from a Native table's alert covers that table and the Deny tables, and no other Native table; the same
// address can be unlocked from a second Native table, and the end of one leaves out what the other still lifts.
//
// GIVEN 192.0.2.1 unlocked from pfB_Own_v4
// WHEN the page also unlocks it from pfB_Other_v4
// THEN pfB_Other_v4 is punched too, and Core holds both
// WHEN the page's Set names only the second one
// THEN pfB_Own_v4 alone gets the address back
// WHEN the page locks it
// THEN pfB_Other_v4 and the Deny tables get it back.
func TestAnIPUnlockFromANativeTableLeavesTheOtherNativeTablesAlone(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := tablesStore(t)
	tables := &fakeTables{}
	h, _ := newHoles(t, store, nil, tables, t.TempDir())
	own, other := hole("192.0.2.1", "pfB_Own_v4", now.Add(time.Hour)), hole("192.0.2.1", "pfB_Other_v4", now.Add(time.Hour))
	if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{own}}); err != nil {
		t.Fatal(err)
	}
	ran(t, tables, 0, "punch", "pfB_Own_v4", "pfB_Abuse_v4", "pfB_Spam_v4", "pfB_Deny_Aggregated_v4")

	if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{own, other}}); err != nil {
		t.Fatal(err)
	}
	if got := tables.did(); !slices.Contains(got, "punch pfB_Other_v4 192.0.2.1") {
		t.Errorf("the Outpost ran %q, want pfB_Other_v4 punched", got)
	}
	if got := storedHoles(t, store); len(got) != 2 {
		t.Errorf("Core holds %v, want both unlocks", got)
	}

	n := len(tables.did())
	if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{other}}); err != nil {
		t.Fatal(err)
	}
	ran(t, tables, n, "restore", "pfB_Own_v4")

	n = len(tables.did())
	if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{}}); err != nil {
		t.Fatal(err)
	}
	ran(t, tables, n, "restore", "pfB_Other_v4", "pfB_Abuse_v4", "pfB_Spam_v4", "pfB_Deny_Aggregated_v4")
}

// Scenario: two unlocks of one address sent in one Set lift the Deny tables too.
func TestTwoIPUnlocksOfOneAddressInOneSetLiftTheDenyTables(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := tablesStore(t)
	tables := &fakeTables{}
	h, _ := newHoles(t, store, nil, tables, t.TempDir())
	if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{hole("192.0.2.1", "pfB_Own_v4", now.Add(time.Hour)),
		hole("192.0.2.1", "pfB_Other_v4", now.Add(time.Hour))}}); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"pfB_Own_v4", "pfB_Other_v4", "pfB_Abuse_v4", "pfB_Spam_v4", "pfB_Deny_Aggregated_v4"} {
		if got := tables.did(); !slices.Contains(got, "punch "+table+" 192.0.2.1") {
			t.Errorf("the Outpost ran %q, want %s punched", got, table)
		}
	}
}

// Scenario: an address the alert's table no longer holds is still unlocked from the Deny tables that hold it.
func TestAnIPUnlockFromATableThatDroppedTheAddressLiftsTheOthers(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	tables := &fakeTables{}
	h, _ := newHoles(t, tablesStore(t), nil, tables, t.TempDir())
	if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{hole("192.0.2.1", "pfB_Clean_v4", now.Add(time.Hour))}}); err != nil {
		t.Fatalf("set = %v, want the other Deny tables unlocked", err)
	}
	ran(t, tables, 0, "punch", "pfB_Abuse_v4", "pfB_Spam_v4", "pfB_Deny_Aggregated_v4")
}

// Scenario: one table that cannot be punched does not stop the others, is reported by name, and the unlock keeps its end.
//
// GIVEN an Outpost that cannot change pfB_Abuse_v4
// WHEN the page unlocks 192.0.2.1 for a minute
// THEN the other Deny tables are punched, the Set fails naming pfB_Abuse_v4, and Core holds the unlock
// WHEN the minute ends
// THEN the punched tables get the address back and Core holds no unlock.
func TestAnIPUnlockOneTableRefusesStillLiftsTheOthersUntilItsEnd(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	clk := useWallClock(t, now)
	store := tablesStore(t)
	tables := &fakeTables{}
	h := newIPHoles(store, t.TempDir()+"/ip-unlocks.pending", t.Logf)
	h.job = func(op, table, address string) error {
		if op == "punch" && table == "pfB_Abuse_v4" {
			return errors.New("the Outpost's punch in pfB_Abuse_v4: pfctl failed")
		}
		return tables.job(op, table, address)
	}
	startHoles(t, h, store)
	want := hole("192.0.2.1", "pfB_Abuse_v4", now.Add(time.Minute))
	if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{want}}); err == nil || !strings.Contains(err.Error(), "pfB_Abuse_v4") {
		t.Errorf("set = %v, want the failure in pfB_Abuse_v4", err)
	}
	ran(t, tables, 0, "punch", "pfB_Spam_v4", "pfB_Deny_Aggregated_v4")
	if got := storedHoles(t, store); !slices.Equal(got, []update.IPHole{want}) {
		t.Fatalf("Core holds %v, want the unlock kept until its end", got)
	}
	clk.set(now.Add(time.Minute))
	waitFor(t, func() bool { return len(storedHoles(t, store)) == 0 })
	ran(t, tables, 2, "restore", "pfB_Abuse_v4", "pfB_Spam_v4", "pfB_Deny_Aggregated_v4")
}

// Scenario: the put-back of one table fails at the end: the others are blocked again at once, and the undo is retried.
func TestAnIPUnlocksEndBlocksEveryTableItCanAndRetriesTheRest(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	clk := useWallClock(t, now)
	store := tablesStore(t)
	tables := &fakeTables{}
	h := newIPHoles(store, t.TempDir()+"/ip-unlocks.pending", t.Logf)
	fail := true
	tried := make(chan struct{}, 8)
	h.job = func(op, table, address string) error {
		if op == "restore" && table == "pfB_Abuse_v4" && fail {
			fail = false // the one worker: the ledger runs one undo at a time
			tried <- struct{}{}
			return errors.New("pfctl failed")
		}
		return tables.job(op, table, address)
	}
	startHoles(t, h, store)
	exp := now.Add(time.Minute)
	if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{hole("192.0.2.1", "pfB_Abuse_v4", exp)}}); err != nil {
		t.Fatal(err)
	}
	clk.set(exp)
	select {
	case <-tried:
	case <-time.After(watchdog):
		t.Fatal("STUCK: the expiry asked nothing of the Outpost")
	}
	waitFor(t, func() bool {
		got := tables.did()
		return slices.Contains(got, "restore pfB_Spam_v4 192.0.2.1") && slices.Contains(got, "restore pfB_Deny_Aggregated_v4 192.0.2.1")
	})
	if got := storedHoles(t, store); len(got) != 1 {
		t.Errorf("after the failed put-back Core holds %v, want the unlock kept for its retry", got)
	}
	retryAt := exp.Add(undoRetryMin)
	waitFor(t, func() bool { return clk.waitsFor(retryAt) }) // the retry is armed (#4766)
	clk.set(retryAt)
	waitFor(t, func() bool { return slices.Contains(tables.did(), "restore pfB_Abuse_v4 192.0.2.1") })
	waitFor(t, func() bool { return len(storedHoles(t, store)) == 0 })
}

// Scenario: the API takes one address from two tables, refuses the same pair twice, and names the Deny tables an unlock covers,
// so that the page offers to lock the address in each of them.
func TestTheAPIGivesTheDenyTablesAnIPUnlockCovers(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := tablesStore(t)
	h, _ := newHoles(t, store, nil, &fakeTables{}, t.TempDir())
	methods := ipUnlockMethods(h)
	c := func(method, body string) (any, error) { return methods[method].call(t.Context(), []byte(body)) }
	exp := strconv.FormatInt(now.Add(time.Hour).Unix(), 10)
	row := func(table string) string {
		return `{"address":"192.0.2.1","table":"` + table + `","expires":` + exp + `}`
	}

	_, err := c("SetTemporaryIPUnlocks", `{"unlocks":[`+row("pfB_Own_v4")+`,`+row("pfB_Own_v4")+`]}`)
	var refused *apiError
	if !errors.As(err, &refused) || refused.Code != codeInvalidArgument || refused.FieldErrors[0].Field != "unlocks[1].address" {
		t.Errorf("the same address and table twice = %v, want %d naming unlocks[1].address", err, http.StatusBadRequest)
	}
	if _, err := c("SetTemporaryIPUnlocks", `{"unlocks":[`+row("pfB_Own_v4")+`,`+row("pfB_Other_v4")+`]}`); err != nil {
		t.Fatalf("one address from two tables = %v, want it carried out", err)
	}
	got, err := c("GetTemporaryIPUnlocks", `{}`)
	if err != nil {
		t.Fatal(err)
	}
	wantRows := `{"unlocks":[` + row("pfB_Other_v4") + `,` + row("pfB_Own_v4") + `],"denyTables":["pfB_Deny_Aggregated_v4","pfB_Abuse_v4","pfB_Clean_v4","pfB_Six_v6","pfB_Spam_v4"]}`
	if b, err := json.Marshal(got); err != nil || string(b) != wantRows {
		t.Errorf("GetTemporaryIPUnlocks = %s, %v, want %s", b, err, wantRows)
	}
}

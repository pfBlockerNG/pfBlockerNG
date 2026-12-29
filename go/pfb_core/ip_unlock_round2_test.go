package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// Review round 2 of #4702: a Set kept out of the gate by a holder that is not an Update, a row that expired between the page's
// Get and its Set, a put-back that fails, and an exempt list too long.

// Scenario: a Set kept out by a Hold that is no Update (the log trim, RemoveData) is carried out once the Hold ends.
//
// GIVEN a Hold on the gate that is not an Update, and the gate's release waking Core's IP unlocks, as main wires it
// WHEN the page unlocks 192.0.2.1 from pfB_Abuse_v4
// THEN Core answers that the Unlock is queued
// WHEN the Hold ends, the clock unmoved
// THEN the Outpost punches the table and Core holds the unlock.
func TestAnIPUnlockKeptOutByAHoldIsCarriedOutWhenTheHoldEnds(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now) // no wait of this clock ever ends: only the Hold's end can wake the retry
	store := holeStore(t)
	tables := &fakeTables{}
	gate := update.New(filepath.Join(t.TempDir(), "update.log"), nil, nil)
	t.Cleanup(gate.Stop)
	h, _ := newHoles(t, store, gate, tables, t.TempDir())
	gate.Released = h.wake
	release, holding, held := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() { held <- gate.Hold(func() error { close(holding); <-release; return nil }) }()
	<-holding
	want := hole("192.0.2.1", "pfB_Abuse_v4", now.Add(time.Hour))

	if queued, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{want}}); err != nil || !queued {
		t.Fatalf("set = %v, %v; want it queued", queued, err)
	}
	close(release)
	if err := <-held; err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return slices.Equal(tables.did(), []string{"punch pfB_Abuse_v4 192.0.2.1"}) })
	waitFor(t, func() bool { return slices.Equal(storedHoles(t, store), []update.IPHole{want}) })
}

// Scenario: a queued Set kept out by a worker an earlier Core left running, whose end wakes nothing in this Core, is tried
// again with the ledger's backoff.
//
// GIVEN an Unlock of 192.0.2.1 from pfB_Abuse_v4 that a stopped Core kept queued, and a gate whose admission is refused as
// running until the clock moves (a worker kept from an earlier Core holds the operation lock)
// WHEN Core starts and tries the queued Set
// THEN the try is refused as running
// WHEN the worker has ended and the backoff's waits end
// THEN the Outpost punches the table and Core holds the unlock.
func TestAnIPUnlockKeptOutByAnEarlierCoresWorkerIsTriedAgain(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	clk := useWallClock(t, now)
	store := holeStore(t)
	tables := &fakeTables{}
	gate := update.New(filepath.Join(t.TempDir(), "update.log"), nil, nil)
	t.Cleanup(gate.Stop)
	gate.Admit = func(string) (*update.Admission, error) {
		if clockNow().Before(now.Add(undoRetryMin)) {
			return nil, update.ErrRunning
		}
		return nil, nil
	}
	want := hole("192.0.2.1", "pfB_Abuse_v4", now.Add(time.Hour))
	dir := t.TempDir()
	h := newIPHoles(store, filepath.Join(dir, "ip-unlocks.pending"), t.Logf)
	h.job = tables.job
	l := newLedger(store, gate, map[string]func(tempAction) error{ipUnlockKind: h.undo}, t.Logf)
	h.temp = l
	b, err := json.Marshal(ipUnlockRequest{Unlocks: []update.IPHole{want}, Punch: []update.IPHole{want}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.pending, b, 0o600); err != nil {
		t.Fatal(err)
	}
	first := h.next // the start's one wake is the only one: no Set comes
	ctx, cancel := context.WithCancel(context.Background())
	l.start(ctx)
	h.start(ctx)
	t.Cleanup(func() { cancel(); h.close(); l.close() })

	<-first.done
	if !errors.Is(first.err, update.ErrRunning) {
		t.Fatalf("the first try ended with %v, want it refused as running", first.err)
	}
	clk.set(now.Add(undoRetryMax)) // the worker has ended, and every wait of the backoff ends
	waitFor(t, func() bool { return slices.Equal(tables.did(), []string{"punch pfB_Abuse_v4 192.0.2.1"}) })
	waitFor(t, func() bool { return slices.Equal(storedHoles(t, store), []update.IPHole{want}) })
}

// Scenario: an unlock that expired between the page's Get and its Set does not fail the Set, whether Core still holds it or not
// (issue #5813).
//
// GIVEN Core holding 192.0.2.1 unlocked from pfB_Abuse_v4 until now (its undo not run yet)
// WHEN the page sends that unlock back with a new unlock of 192.0.2.2
// THEN the Set is carried out: 192.0.2.2 is punched and held, and the expired unlock is put back and dropped
// WHEN the page sends an unlock of 192.0.2.3 that ends now, which Core does not hold, beside that of 192.0.2.2
// THEN the Set is carried out without it: the Outpost is asked nothing more, and Core holds 192.0.2.2 alone.
func TestASetCarryingAnUnlockThatHasJustExpiredIsCarriedOut(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := holeStore(t)
	tables := &fakeTables{}
	h, l := newHoles(t, store, nil, tables, t.TempDir())
	set := ipUnlockMethods(h)["SetTemporaryIPUnlocks"].call
	exp, past := strconv.FormatInt(now.Add(time.Hour).Unix(), 10), strconv.FormatInt(now.Unix(), 10)
	if _, err := h.set(ipUnlockRequest{}); err != nil { // behind the worker's check as it starts, which would put the address back itself
		t.Fatal(err)
	}
	// as the page sees it a moment later: its Get gave the unlock back, and it has expired since, its undo not run yet
	// under the hold: Core's worker, which runs already, may write the store too
	if err := l.hold(func() error {
		return update.SetIPHoles(store, []update.IPHole{{Address: "192.0.2.1", Table: "pfB_Abuse_v4", Expires: now.Unix()}})
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := set(context.Background(), []byte(`{"unlocks":[{"address":"192.0.2.1","table":"pfB_Abuse_v4","expires":`+past+
		`},{"address":"192.0.2.2","table":"pfB_Abuse_v4","expires":`+exp+`}]}`)); err != nil {
		t.Fatalf("the Set failed: %v", err)
	}
	if got := tables.did(); !slices.Equal(got, []string{"restore pfB_Abuse_v4 192.0.2.1", "punch pfB_Abuse_v4 192.0.2.2"}) {
		t.Errorf("the Outpost ran %q", got)
	}
	if got := storedHoles(t, store); !slices.Equal(got, []update.IPHole{hole("192.0.2.2", "pfB_Abuse_v4", now.Add(time.Hour))}) {
		t.Errorf("Core holds %v", got)
	}

	if _, err := set(context.Background(), []byte(`{"unlocks":[{"address":"192.0.2.2","table":"pfB_Abuse_v4","expires":`+exp+
		`},{"address":"192.0.2.3","table":"pfB_Abuse_v4","expires":`+past+`}]}`)); err != nil {
		t.Errorf("a Set with an unlock that ends now = %v, want it carried out without that one", err)
	}
	if got := tables.did(); len(got) != 2 {
		t.Errorf("after the second Set the Outpost had run %q, want nothing more than after the first", got)
	}
	if got := storedHoles(t, store); !slices.Equal(got, []update.IPHole{hole("192.0.2.2", "pfB_Abuse_v4", now.Add(time.Hour))}) {
		t.Errorf("Core holds %v after the second Set", got)
	}
}

// Scenario: a put-back that fails keeps that unlock held and does not stop the rest of the Set, as a failed punch does not.
//
// GIVEN 192.0.2.1 unlocked from pfB_Abuse_v4, and the Outpost failing every put-back
// WHEN the page locks 192.0.2.1 and unlocks 192.0.2.2 in one Set
// THEN the Set fails, naming the put-back, yet 192.0.2.2 is punched and held, and 192.0.2.1 stays held until its undo.
func TestAFailedPutBackKeepsItsUnlockAndTheRestOfTheSetIsCarriedOut(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := holeStore(t)
	tables := &fakeTables{}
	h, _ := newHoles(t, store, nil, tables, t.TempDir())
	first, second := hole("192.0.2.1", "pfB_Abuse_v4", now.Add(time.Hour)), hole("192.0.2.2", "pfB_Abuse_v4", now.Add(time.Hour))
	if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{first}}); err != nil {
		t.Fatal(err)
	}
	tables.mu.Lock()
	tables.fail, tables.failOn = errors.New("pfctl: Table does not exist."), "restore"
	tables.mu.Unlock()

	if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{second}}); err == nil || !strings.Contains(err.Error(), "Table does not exist") {
		t.Errorf("set = %v, want the put-back's failure", err)
	}
	if got := tables.did(); !slices.Equal(got, []string{"punch pfB_Abuse_v4 192.0.2.1", "punch pfB_Abuse_v4 192.0.2.2"}) {
		t.Errorf("the Outpost ran %q", got)
	}
	if got := storedHoles(t, store); !slices.Equal(got, []update.IPHole{first, second}) {
		t.Errorf("Core holds %v, want both unlocks", got)
	}
}

// Scenario: an exempt list too long is refused against its own field.
func TestTooManyExemptAddressesAreRefusedAgainstTheExemptField(t *testing.T) {
	exempt := strings.TrimSuffix(strings.Repeat(`"192.0.2.1",`, maxUnlocks+1), ",")
	resp, err := ipUnlockMethods(nil)["SetTemporaryIPUnlocks"].call(context.Background(), []byte(`{"unlocks":[],"exempt":[`+exempt+`]}`))
	if resp != nil {
		t.Fatalf("call = %v, want a refusal", resp)
	}
	var apiErr *apiError
	if !errors.As(err, &apiErr) || len(apiErr.FieldErrors) != 1 || apiErr.FieldErrors[0].Field != "exempt" {
		t.Errorf("call refused with %#v, want the field exempt", err)
	}
}

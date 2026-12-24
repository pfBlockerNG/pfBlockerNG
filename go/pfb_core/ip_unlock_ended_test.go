package main

import (
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// issue #5813: an unlock that has ended is no part of a Set, whether Core still holds it or its undo has run.

// Scenario: a Set that names an unlock whose undo has run is carried out without it.
//
// GIVEN 192.0.2.1 unlocked, read by the page, and ended by its undo
// WHEN the page sends what it read with a new unlock of 192.0.2.2
// THEN 192.0.2.2 is unlocked, and nothing more happens to 192.0.2.1
// WHEN the page sends the ended unlock alone
// THEN Core answers {} and locks 192.0.2.2, since the Set names no unlock that lives.
func TestASetNamingAnUnlockWhoseUndoHasRunIsCarriedOut(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	clk := useWallClock(t, now)
	c, tables, _ := startIPUnlockCore(t)
	row := func(address string, end time.Time) string {
		return `{"address":"` + address + `","table":"pfB_Abuse_v4","expires":` + strconv.FormatInt(end.Unix(), 10) + `}`
	}
	end := now.Add(time.Minute)
	a, b := row("192.0.2.1", end), row("192.0.2.2", now.Add(time.Hour))
	wantJSON(t, c.post("SetTemporaryIPUnlocks", `{"requestId":"i1","unlocks":[`+a+`]}`), http.StatusOK, `{}`)
	clk.set(end)
	waitFor(t, func() bool { return slices.Contains(tables.did(), "restore pfB_Abuse_v4 192.0.2.1") })
	waitFor(t, func() bool {
		return strings.TrimSpace(string(c.post("GetTemporaryIPUnlocks", `{}`).body)) == `{"unlocks":[]}`
	})

	wantJSON(t, c.post("SetTemporaryIPUnlocks", `{"requestId":"i2","unlocks":[`+a+`,`+b+`]}`), http.StatusOK, `{}`)
	wantJSON(t, c.post("GetTemporaryIPUnlocks", `{}`), http.StatusOK, `{"unlocks":[`+b+`]}`)
	wantJSON(t, c.post("SetTemporaryIPUnlocks", `{"requestId":"i3","unlocks":[`+a+`]}`), http.StatusOK, `{}`)
	wantJSON(t, c.post("GetTemporaryIPUnlocks", `{}`), http.StatusOK, `{"unlocks":[]}`)
	if got, want := tables.did(), []string{"punch pfB_Abuse_v4 192.0.2.1", "restore pfB_Abuse_v4 192.0.2.1",
		"punch pfB_Abuse_v4 192.0.2.2", "restore pfB_Abuse_v4 192.0.2.2"}; !slices.Equal(got, want) {
		t.Errorf("the Outpost ran %q, want %q", got, want)
	}
	wantError(t, c.post("SetTemporaryIPUnlocks", `{"requestId":"i4","unlocks":[{"address":"192.0.2.1","table":"pfB_Abuse_v4","expires":-5}]}`),
		http.StatusBadRequest, codeInvalidArgument, "unlocks[0].expires")
}

// Scenario: an ended unlock that a Set names does not undo a queued exemption of its address.
func TestAnEndedUnlockInASetLeavesAQueuedExemption(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := holeStore(t)
	ended := hole("192.0.2.1", "pfB_Abuse_v4", now)
	if err := update.SetIPHoles(store, []update.IPHole{ended}); err != nil {
		t.Fatal(err)
	}
	h := newIPHoles(store, filepath.Join(t.TempDir(), "ip-unlocks.pending"), t.Logf) // never started: a Set stays queued
	h.answerWait = 0
	if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{}, Exempt: []string{"192.0.2.1"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.set(ipUnlockRequest{Unlocks: []update.IPHole{ended}}); err != nil {
		t.Fatal(err)
	}
	if req, ok := h.readPending(); !ok || !slices.Equal(req.Exempt, []string{"192.0.2.1"}) {
		t.Errorf("the queued Set = %+v, want the exemption kept", req)
	}
}

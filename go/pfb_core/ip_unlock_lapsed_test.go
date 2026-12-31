package main

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// issue #5811: an unlock ends when an Update leaves it nothing to lift, because GeoIP or a Custom Source holds the address.

// lapse republishes, as an Update would, the Deny sets of tablesStore so that Spam's Custom Source alone blocks 192.0.2.1.
func lapse(t *testing.T, store *resources.Store) {
	t.Helper()
	keepIn(t, store, "ip-set/Spam/ipv4", "deny")
	keepIn(t, store, "ip-aggregate/deny/ipv4", "deny")
	dropFrom(t, store, "ip-set/Abuse/ipv4")
}

// dropFrom republishes the Deny set id without 192.0.2.1.
func dropFrom(t *testing.T, store *resources.Store, id string) {
	t.Helper()
	if _, err := store.Publish(id, []string{"203.0.113.9"}, map[string]any{"action": "deny", "listClass": "deny"}); err != nil {
		t.Fatal(err)
	}
}

// Scenario: the end of an Update ends the unlock that lifts nothing any more, as a Lock does, and leaves the others.
//
// GIVEN 192.0.2.1 unlocked from pfB_Abuse_v4, and 198.51.100.7 from pfB_Clean_v4
// WHEN an Update leaves 192.0.2.1 to Spam's Custom Source alone, and ends
// THEN Core holds the unlock of 198.51.100.7 alone, and the Outpost restored 192.0.2.1 in the tables that hold it.
func TestAnUpdateThatBlocksAnUnlockedAddressAgainEndsItsUnlock(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := tablesStore(t)
	tables := &fakeTables{}
	h, _ := newHoles(t, store, nil, tables, t.TempDir())
	stays := hole("198.51.100.7", "pfB_Clean_v4", now.Add(time.Hour))
	if _, err := h.set(ipUnlockRequest{Unlocks: append(fromTables(now.Add(time.Hour), "pfB_Abuse_v4"), stays)}); err != nil {
		t.Fatal(err)
	}
	n := len(tables.did())
	lapse(t, store)
	h.updated()
	waitFor(t, func() bool { return slices.Equal(storedHoles(t, store), []update.IPHole{stays}) })
	ran(t, tables, n, "restore", "pfB_Spam_v4", "pfB_Deny_Aggregated_v4")
}

// Scenario: an unlock stays while it still lifts a block somewhere, and while no table holds its address.
//
// The Set sent after the Update runs behind the check, so the check has ended when it answers.
func TestAnUnlockThatLiftsABlockOrMeetsNoneStaysAfterAnUpdate(t *testing.T) {
	for name, publish := range map[string]func(*testing.T, *resources.Store){
		"its own table keeps the address, another is still open": func(t *testing.T, store *resources.Store) {
			keepIn(t, store, "ip-set/Abuse/ipv4", "deny")
			keepIn(t, store, "ip-aggregate/deny/ipv4", "deny")
		},
		"no table holds the address": func(t *testing.T, store *resources.Store) {
			for _, id := range []string{"ip-set/Abuse/ipv4", "ip-set/Spam/ipv4", "ip-aggregate/deny/ipv4"} {
				dropFrom(t, store, id)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			now := time.Unix(time.Now().Unix(), 0)
			useWallClock(t, now)
			store := tablesStore(t)
			tables := &fakeTables{}
			h, _ := newHoles(t, store, nil, tables, t.TempDir())
			held := fromTables(now.Add(time.Hour), "pfB_Abuse_v4")
			if _, err := h.set(ipUnlockRequest{Unlocks: held}); err != nil {
				t.Fatal(err)
			}
			n := len(tables.did())
			publish(t, store)
			h.updated()
			if _, err := h.set(ipUnlockRequest{Unlocks: held}); err != nil {
				t.Fatalf("the unlock sent back unchanged = %v, want it taken", err)
			}
			if got := storedHoles(t, store); !slices.Equal(got, held) {
				t.Errorf("Core holds %v, want %v", got, held)
			}
			ran(t, tables, n, "restore")
		})
	}
}

// Scenario: of two rows of one address, the one that lifts nothing ends, and only its own table is restored.
func TestOfTwoUnlocksOfAnAddressOnlyTheOneThatLiftsNothingEnds(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := tablesStore(t)
	tables := &fakeTables{}
	h, _ := newHoles(t, store, nil, tables, t.TempDir())
	if _, err := h.set(ipUnlockRequest{Unlocks: fromTables(now.Add(time.Hour), "pfB_Own_v4", "pfB_Other_v4")}); err != nil {
		t.Fatal(err)
	}
	n := len(tables.did())
	lapse(t, store)
	keepIn(t, store, "ip-set/Own/ipv4", "native")
	h.updated()
	waitFor(t, func() bool {
		return slices.Equal(storedHoles(t, store), fromTables(now.Add(time.Hour), "pfB_Other_v4"))
	})
	ran(t, tables, n, "restore", "pfB_Own_v4")
}

// Scenario: a Set queued behind the Update that ends an unlock does not bring it back, nor hold a new one that lifts nothing.
//
// GIVEN 192.0.2.1 unlocked from pfB_Abuse_v4, and an Update running
// WHEN the page sends that unlock until later, 192.0.2.1 from pfB_Own_v4 and 198.51.100.7 from pfB_Clean_v4, and the Update then
// leaves 192.0.2.1 to Custom Sources alone and ends
// THEN 198.51.100.7 alone is unlocked.
func TestASetQueuedBehindTheUpdateDoesNotKeepAnUnlockThatLiftsNothing(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := tablesStore(t)
	if err := update.SetIPHoles(store, fromTables(now.Add(time.Hour), "pfB_Abuse_v4")); err != nil {
		t.Fatal(err)
	}
	gate, end := runningUpdate(t)
	tables := &fakeTables{}
	h, _ := newHoles(t, store, gate, tables, t.TempDir())
	clean := hole("198.51.100.7", "pfB_Clean_v4", now.Add(time.Hour))
	if queued, err := h.set(ipUnlockRequest{Unlocks: append(fromTables(now.Add(2*time.Hour), "pfB_Abuse_v4", "pfB_Own_v4"), clean)}); err != nil || !queued {
		t.Fatalf("set = %v, %v; want it queued", queued, err)
	}
	lapse(t, store)
	keepIn(t, store, "ip-set/Own/ipv4", "native")
	end()
	waitFor(t, func() bool { return gate.Hold(func() error { return nil }) == nil })
	h.updated()
	waitFor(t, func() bool { _, queued, _ := h.get(); return !queued })
	if got := storedHoles(t, store); !slices.Equal(got, []update.IPHole{clean}) {
		t.Errorf("Core holds %v, want %v alone", got, clean)
	}
	if got := tables.did(); !slices.Contains(got, "punch pfB_Clean_v4 198.51.100.7") || slices.ContainsFunc(got, func(r string) bool { return strings.HasPrefix(r, "punch") && strings.HasSuffix(r, " 192.0.2.1") }) {
		t.Errorf("the Outpost ran %q, want 198.51.100.7 alone punched", got)
	}
}

// Scenario: a Core that stopped after the Update, before it ended the unlock, ends it as it starts.
func TestACoreThatStartsEndsAnUnlockThatLiftsNothing(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := tablesStore(t)
	if err := update.SetIPHoles(store, fromTables(now.Add(time.Hour), "pfB_Abuse_v4")); err != nil {
		t.Fatal(err)
	}
	lapse(t, store)
	tables := &fakeTables{}
	newHoles(t, store, nil, tables, t.TempDir())
	waitFor(t, func() bool { return len(storedHoles(t, store)) == 0 })
	ran(t, tables, 0, "restore", "pfB_Spam_v4", "pfB_Deny_Aggregated_v4")
}

// Scenario: the end of an unlock that the Outpost is too busy for is tried again with the backoff.
func TestTheEndOfAnUnlockThatLiftsNothingIsTriedAgainWhileTheOutpostIsBusy(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	clk := useWallClock(t, now)
	store := tablesStore(t)
	held := fromTables(now.Add(time.Hour), "pfB_Abuse_v4")
	if err := update.SetIPHoles(store, held); err != nil {
		t.Fatal(err)
	}
	lapse(t, store)
	tables := &fakeTables{fail: fmt.Errorf("the Outpost's restore: %w", errIPHoleBusy)}
	newHoles(t, store, nil, tables, t.TempDir())
	retryAt := now.Add(undoRetryMin)
	waitFor(t, func() bool { return clk.waitsFor(retryAt) })
	if got := storedHoles(t, store); !slices.Equal(got, held) {
		t.Errorf("Core holds %v while the Outpost is busy, want %v", got, held)
	}
	tables.failWith(nil)
	clk.set(retryAt)
	waitFor(t, func() bool { return len(storedHoles(t, store)) == 0 })
	ran(t, tables, 0, "restore", "pfB_Spam_v4", "pfB_Deny_Aggregated_v4")
}

// Scenario: without an unlock, the end of an Update takes no Hold. The Set after it runs behind the check, and takes the only one.
func TestTheEndOfAnUpdateTakesNoHoldWithoutAnUnlock(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	gate := update.New(filepath.Join(t.TempDir(), "update.log"), nil, nil)
	t.Cleanup(gate.Stop)
	holds := make(chan struct{}, 8)
	gate.Released = func() { holds <- struct{}{} }
	h, _ := newHoles(t, tablesStore(t), gate, &fakeTables{}, t.TempDir())
	h.updated()
	waitFor(t, func() bool { return len(h.wakeC) == 0 })
	if _, err := h.set(ipUnlockRequest{Unlocks: fromTables(now.Add(time.Hour), "pfB_Abuse_v4")}); err != nil {
		t.Fatal(err)
	}
	if got := len(holds); got != 1 {
		t.Errorf("%d Holds were taken, want the Set's alone", got)
	}
}

// Scenario: an unlock cannot be made longer once GeoIP or a Custom Source of its table holds the address; sent back as it is, or
// with an earlier end, it is taken.
func TestAnUnlockItsCustomListBlocksCannotBeExtended(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := tablesStore(t)
	tables := &fakeTables{}
	h, _ := newHoles(t, store, nil, tables, t.TempDir())
	other := hole("198.51.100.7", "pfB_Clean_v4", now.Add(2*time.Hour)) // its later end is not the first one's
	set := func(end time.Time) error {
		_, err := h.set(ipUnlockRequest{Unlocks: append(fromTables(end, "pfB_Abuse_v4"), other)})
		return err
	}
	end := now.Add(time.Hour)
	if err := set(end); err != nil {
		t.Fatal(err)
	}
	keepIn(t, store, "ip-set/Abuse/ipv4", "deny") // Spam and the aggregate still list it through a feed alone
	if err := set(end.Add(time.Minute)); !errors.As(err, new(ipKeptError)) {
		t.Errorf("a later end = %v, want it refused for the Custom Source", err)
	}
	if got := storedHoles(t, store); !slices.Equal(got, append(fromTables(end, "pfB_Abuse_v4"), other)) {
		t.Errorf("Core holds %v, want the unlocks as they were", got)
	}
	for _, at := range []time.Time{end, end.Add(-time.Minute)} {
		if err := set(at); err != nil {
			t.Errorf("the end %v = %v, want it taken", at, err)
		}
	}
}

// Scenario: an unlock whose address no table holds just now can be made longer, as a feed can bring the address back.
func TestAnUnlockWhoseAddressNoTableHoldsCanBeExtended(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := tablesStore(t)
	h, _ := newHoles(t, store, nil, &fakeTables{}, t.TempDir())
	if _, err := h.set(ipUnlockRequest{Unlocks: fromTables(now.Add(time.Hour), "pfB_Abuse_v4")}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"ip-set/Abuse/ipv4", "ip-set/Spam/ipv4", "ip-aggregate/deny/ipv4"} {
		dropFrom(t, store, id)
	}
	longer := fromTables(now.Add(2*time.Hour), "pfB_Abuse_v4")
	if _, err := h.set(ipUnlockRequest{Unlocks: longer}); err != nil {
		t.Fatalf("the later end = %v, want it taken", err)
	}
	if got := storedHoles(t, store); !slices.Equal(got, longer) {
		t.Errorf("Core holds %v, want %v", got, longer)
	}
}

// Scenario: a queued extension that the page reads and sends back is no extension of its own.
func TestAQueuedExtensionSentBackIsTaken(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := tablesStore(t)
	if err := update.SetIPHoles(store, fromTables(now.Add(time.Hour), "pfB_Abuse_v4")); err != nil {
		t.Fatal(err)
	}
	h := newIPHoles(store, filepath.Join(t.TempDir(), "ip-unlocks.pending"), t.Logf) // never started: a Set stays queued
	h.answerWait = 0
	longer := ipUnlockRequest{Unlocks: fromTables(now.Add(2*time.Hour), "pfB_Abuse_v4")}
	if _, err := h.set(longer); err != nil {
		t.Fatal(err)
	}
	keepIn(t, store, "ip-set/Abuse/ipv4", "deny")
	if _, err := h.set(longer); err != nil {
		t.Errorf("the queued extension sent back = %v, want it taken", err)
	}
}

// Scenario: an unlock of the queued Set that the page sends back, with a click on another address, is not checked as a new one.
//
// GIVEN a queued Set that unlocks 192.0.2.1, held already or not, and an Update that leaves the unlock nothing to lift, or its table
// WHEN the page unlocks 198.51.100.7 and sends the unlock of 192.0.2.1 back
// THEN Core takes the Set.
func TestAQueuedUnlockSentBackDoesNotRefuseASet(t *testing.T) {
	for name, held := range map[string]bool{"a new unlock": false, "a held one, to be punched again": true} {
		for change, publish := range map[string]func(*testing.T, *resources.Store){
			"its Custom Source": func(t *testing.T, store *resources.Store) { keepIn(t, store, "ip-set/Abuse/ipv4", "deny") },
			"no table": func(t *testing.T, store *resources.Store) {
				for _, id := range []string{"ip-set/Abuse/ipv4", "ip-set/Spam/ipv4", "ip-aggregate/deny/ipv4"} {
					dropFrom(t, store, id)
				}
			},
		} {
			t.Run(name+", now in "+change, func(t *testing.T) {
				now := time.Unix(time.Now().Unix(), 0)
				useWallClock(t, now)
				store := tablesStore(t)
				h := newIPHoles(store, filepath.Join(t.TempDir(), "ip-unlocks.pending"), t.Logf) // never started: a Set stays queued
				h.answerWait = 0
				if held {
					if err := update.SetIPHoles(store, fromTables(now.Add(time.Hour), "pfB_Abuse_v4")); err != nil {
						t.Fatal(err)
					}
					h.setUnpunched(fromTables(now.Add(time.Hour), "pfB_Abuse_v4")[0], true)
				}
				queued := fromTables(now.Add(2*time.Hour), "pfB_Abuse_v4")
				if _, err := h.set(ipUnlockRequest{Unlocks: queued}); err != nil {
					t.Fatal(err)
				}
				publish(t, store)
				if _, err := h.set(ipUnlockRequest{Unlocks: append(queued, hole("198.51.100.7", "pfB_Clean_v4", now.Add(time.Hour)))}); err != nil {
					t.Errorf("the Set = %v, want it taken", err)
				}
			})
		}
	}
}

// Scenario: Core itself ends the unlock when an Update that it ran ends.
func TestCoreEndsAnUnlockThatLiftsNothingWhenItsUpdateEnds(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now) // no wait of this clock ends: only the Update's end can have Core look
	c, tables, f := startIPUnlockCore(t)
	exp := strconv.FormatInt(now.Add(time.Hour).Unix(), 10)
	wantJSON(t, c.post("SetTemporaryIPUnlocks", `{"requestId":"i1","unlocks":[{"address":"192.0.2.1","table":"pfB_Abuse_v4","expires":`+exp+`}]}`),
		http.StatusOK, `{}`)
	wantJSON(t, c.post("StartUpdate", `{"requestId":"u1","trigger":"manual"}`), http.StatusOK, `{}`)
	list := filepath.Join(t.TempDir(), "custom.txt")
	if err := os.WriteFile(list, []byte("192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := resources.Open(filepath.Join(filepath.Dir(c.state), "store")).Publish("ip-set/Abuse/ipv4", []string{"192.0.2.0/24"},
		map[string]any{"listClass": "deny", "kept": []string{list}}); err != nil {
		t.Fatal(err)
	}
	f.release()
	c.waitFinished("manual")
	waitFor(t, func() bool {
		return strings.HasPrefix(string(c.post("GetTemporaryIPUnlocks", `{}`).body), `{"unlocks":[]`)
	})
	if got := tables.did(); !slices.Equal(got, []string{"punch pfB_Abuse_v4 192.0.2.1", "restore pfB_Abuse_v4 192.0.2.1"}) {
		t.Errorf("the Outpost ran %q, want the address put back", got)
	}
}

// Scenario: a Set that names an unlock while the check after an Update ends it does not bring it back.
//
// GIVEN 192.0.2.1 unlocked from pfB_Abuse_v4, which an Update left to Spam's Custom Source alone, and the check's put-back running
// WHEN the page sends back the unlock it read, with a new one of 198.51.100.7, and the put-back then ends
// THEN Core carries the Set out and holds the unlock of 198.51.100.7 alone, and 192.0.2.1 is not punched again.
func TestASetSentWhileTheCheckEndsAnUnlockDoesNotBringItBack(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := tablesStore(t)
	tables := &fakeTables{}
	h, _ := newHoles(t, store, nil, tables, t.TempDir())
	held := fromTables(now.Add(time.Hour), "pfB_Abuse_v4")
	if _, err := h.set(ipUnlockRequest{Unlocks: held}); err != nil {
		t.Fatal(err)
	}
	n := len(tables.did())
	started, release := make(chan struct{}, 8), make(chan struct{})
	free := sync.OnceFunc(func() { close(release) })
	t.Cleanup(free) // before the worker is closed: a failed check still lets the job end
	tables.mu.Lock()
	tables.seen = func(op, _, _ string) {
		if op == "restore" {
			started <- struct{}{}
			<-release
		}
	}
	tables.mu.Unlock()
	lapse(t, store)
	h.updated()
	waitClosedOrSent(t, started, "the check's put-back did not start")

	exp := strconv.FormatInt(held[0].Expires, 10)
	answer := make(chan error, 1)
	go func() {
		_, err := ipUnlockMethods(h)["SetTemporaryIPUnlocks"].call(t.Context(), []byte(`{"unlocks":[{"address":"192.0.2.1","table":"pfB_Abuse_v4","expires":`+
			exp+`},{"address":"198.51.100.7","table":"pfB_Clean_v4","expires":`+exp+`}]}`))
		answer <- err
	}()
	waitFor(t, func() bool { _, queued, _ := h.get(); return queued }) // the Set is kept: its own check has passed
	free()
	if err := <-answer; err != nil {
		t.Errorf("the Set = %v, want it carried out: 192.0.2.1 is not what it changes", err)
	}
	if got := storedHoles(t, store); !slices.Equal(got, []update.IPHole{hole("198.51.100.7", "pfB_Clean_v4", now.Add(time.Hour))}) {
		t.Errorf("Core holds %v, want the unlock of 198.51.100.7 alone", got)
	}
	if got := tables.did()[n:]; slices.ContainsFunc(got, func(r string) bool { return strings.HasPrefix(r, "punch") && strings.HasSuffix(r, " 192.0.2.1") }) {
		t.Errorf("the Outpost ran %q, want 192.0.2.1 not punched", got)
	}
}

// setWithTheCheck starts h, whose job the test set, with req waiting, so that one try carries it out and checks the unlocks, as
// when a Set comes before the worker saw that the Update ended. between runs once req is kept.
func setWithTheCheck(t *testing.T, h *ipHoles, store *resources.Store, req ipUnlockRequest, between func()) error {
	t.Helper()
	return askWithTheCheck(t, h, store, func() error { _, err := h.set(req); return err }, between)
}

// askWithTheCheck is setWithTheCheck for a Set that ask sends.
func askWithTheCheck(t *testing.T, h *ipHoles, store *resources.Store, ask func() error, between func()) error {
	t.Helper()
	h.answerWait = watchdog
	answer := make(chan error, 1)
	go func() { answer <- ask() }()
	waitFor(t, func() bool { _, queued, _ := h.get(); return queued })
	between()
	h.built.Store(true) // before the worker runs, which start does not promise
	startHoles(t, h, store)
	return <-answer
}

// Scenario: a Set that extends an unlock the check ends in the same try says that the unlock ended.
func TestASetThatExtendsAnUnlockTheUpdateEndedIsAnsweredConflict(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := tablesStore(t)
	if err := update.SetIPHoles(store, fromTables(now.Add(time.Hour), "pfB_Abuse_v4")); err != nil {
		t.Fatal(err)
	}
	h := newIPHoles(store, filepath.Join(t.TempDir(), "ip-unlocks.pending"), t.Logf)
	h.job = (&fakeTables{}).job
	err := setWithTheCheck(t, h, store, ipUnlockRequest{Unlocks: fromTables(now.Add(2*time.Hour), "pfB_Abuse_v4")}, func() { lapse(t, store) })
	if !errors.As(err, new(ipKeptError)) {
		t.Errorf("set = %v, want it refused for the Custom Source", err)
	}
	if got := storedHoles(t, store); len(got) != 0 {
		t.Errorf("Core holds %v, want nothing", got)
	}
}

// Scenario (issue #6462): a Set that fails for the Custom Source alone says so with a code. With another failure beside it, it has
// none, so that a page shows Core's message, which names both.
func TestASetThatFailsForMoreThanTheCustomSourceHasNoCode(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	exp := strconv.FormatInt(now.Add(2*time.Hour).Unix(), 10)
	longer := `{"address":"192.0.2.1","table":"pfB_Abuse_v4","expires":` + exp + `}`
	for _, c := range []struct{ name, unlocks, code, failure string }{
		{"the Custom Source alone", longer, "ip_unlock_kept", ""},
		{"a failed punch too", longer + `,{"address":"198.51.100.7","table":"pfB_Clean_v4","expires":` + exp + `}`, "", "pfctl failed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			store := tablesStore(t)
			if err := update.SetIPHoles(store, fromTables(now.Add(time.Hour), "pfB_Abuse_v4")); err != nil {
				t.Fatal(err)
			}
			h := newIPHoles(store, filepath.Join(t.TempDir(), "ip-unlocks.pending"), t.Logf)
			h.job = (&fakeTables{fail: errors.New("pfctl failed"), failOn: "punch"}).job
			err := askWithTheCheck(t, h, store, func() error {
				_, err := ipUnlockMethods(h)["SetTemporaryIPUnlocks"].call(t.Context(), []byte(`{"unlocks":[`+c.unlocks+`]}`))
				return err
			}, func() { lapse(t, store) })
			var refused *apiError
			if !errors.As(err, &refused) || refused.Code != codeConflict || refused.ReasonCode != c.code ||
				!strings.Contains(refused.Message, "Custom Source") || !strings.Contains(refused.Message, c.failure) {
				t.Errorf("the Set = %+v, want conflict with the reasonCode %q and a message with the Custom Source and %q", refused, c.code, c.failure)
			}
			if c.code != "" && (refused.ReasonParams["address"] != "192.0.2.1" || refused.ReasonParams["table"] != "pfB_Abuse_v4") {
				t.Errorf("the Set's code has %v, want the address and the table of the unlock", refused.ReasonParams)
			}
		})
	}
}

// Scenario: a Set that sends an unlock back as Core holds it changes nothing about it: neither its early end nor a put-back that
// fails then is a failure of the Set.
func TestASetThatSendsAnUnlockTheUpdateEndedAsHeldIsTaken(t *testing.T) {
	for name, fail := range map[string]error{"put back": nil, "a failed put-back": errors.New("pfctl failed")} {
		t.Run(name, func(t *testing.T) {
			now := time.Unix(time.Now().Unix(), 0)
			useWallClock(t, now)
			store := tablesStore(t)
			held, clean := fromTables(now.Add(time.Hour), "pfB_Abuse_v4"), hole("198.51.100.7", "pfB_Clean_v4", now.Add(time.Hour))
			if err := update.SetIPHoles(store, held); err != nil {
				t.Fatal(err)
			}
			var log syncBuffer
			h := newIPHoles(store, filepath.Join(t.TempDir(), "ip-unlocks.pending"), func(f string, a ...any) { fmt.Fprintf(&log, f+"\n", a...) })
			h.job = (&fakeTables{fail: fail, failOn: "restore"}).job
			if err := setWithTheCheck(t, h, store, ipUnlockRequest{Unlocks: append(held, clean)}, func() { lapse(t, store) }); err != nil {
				t.Errorf("set = %v, want it taken", err)
			}
			want := []update.IPHole{clean}
			if fail != nil {
				want = append(held, clean)
				if !strings.Contains(log.String(), "pfctl failed") {
					t.Errorf("Core logged %q, want the failed put-back", log.String())
				}
			}
			if got := storedHoles(t, store); !slices.Equal(got, want) {
				t.Errorf("Core holds %v, want %v", got, want)
			}
		})
	}
}

// Scenario: Core logs once that the check ended an unlock.
func TestCoreLogsOnceThatAnUnlockThatLiftsNothingEnded(t *testing.T) {
	clk := useWallClock(t, unlockTime)
	store := tablesStore(t)
	stays := hole("198.51.100.7", "pfB_Clean_v4", unlockTime.Add(time.Hour))
	if err := update.SetIPHoles(store, append(fromTables(unlockTime.Add(time.Hour), "pfB_Abuse_v4"), stays)); err != nil {
		t.Fatal(err)
	}
	lapse(t, store)
	c := startUnlocksCore(t, clk, store, &fakeTables{}, t.TempDir())
	waitFor(t, func() bool { return slices.Equal(storedHoles(t, store), []update.IPHole{stays}) })
	if _, err := c.set(ipUnlockRequest{Unlocks: []update.IPHole{stays}}); err != nil { // behind the check, which has logged by then
		t.Fatal(err)
	}
	if got := strings.TrimSpace(c.log.String()); strings.Count(got, "\n") != 0 || !strings.Contains(got, "192.0.2.1") || !strings.Contains(got, "pfB_Abuse_v4") {
		t.Errorf("Core logged %q, want one line about 192.0.2.1", got)
	}
}

// Scenario: an unlock stays while the check cannot read a set that would settle it, and Core logs why.
func TestAnUnlockStaysWhileTheCheckCannotReadASet(t *testing.T) {
	clk := useWallClock(t, unlockTime)
	store := tablesStore(t)
	held := fromTables(unlockTime.Add(time.Hour), "pfB_Abuse_v4")
	if err := update.SetIPHoles(store, held); err != nil {
		t.Fatal(err)
	}
	dropFrom(t, store, "ip-set/Abuse/ipv4")
	dropFrom(t, store, "ip-aggregate/deny/ipv4")
	unreadable := t.TempDir() // a directory in the list's place: a read of it fails for root too
	if _, err := store.Publish("ip-set/Spam/ipv4", []string{"192.0.2.1"}, map[string]any{"listClass": "deny", "kept": []string{unreadable}}); err != nil {
		t.Fatal(err)
	}
	tables := &fakeTables{}
	c := startUnlocksCore(t, clk, store, tables, t.TempDir())
	if _, err := c.set(ipUnlockRequest{Unlocks: held}); err != nil { // behind the check, or with it
		t.Errorf("the unlock sent back = %v, want it taken", err)
	}
	if got := c.log.String(); !strings.Contains(got, "192.0.2.1") || !strings.Contains(got, unreadable) {
		t.Errorf("Core logged %q, want why 192.0.2.1 stays", got)
	}
	if got := storedHoles(t, store); !slices.Equal(got, held) {
		t.Errorf("Core holds %v, want %v", got, held)
	}
	if got := tables.did(); len(got) != 0 {
		t.Errorf("the Outpost ran %q, want nothing", got)
	}
}

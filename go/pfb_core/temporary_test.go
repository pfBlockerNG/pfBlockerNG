package main

import (
	"encoding/json"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
)

// issue #1508 (owner amendment, 2026-12-14): Core undoes each temporary action at its own expiry, from a ledger it reads again
// when it starts, never from a periodic check.

// wallClock is the wall clock a test moves: each wait Core asks of it fires once the clock reaches the wait's end.
type wallClock struct {
	mu    sync.Mutex
	now   time.Time
	waits []wallWait
}

type wallWait struct {
	at time.Time
	ch chan time.Time
}

// useWallClock makes clockNow and clockAfter a wallClock at start until the test ends.
func useWallClock(t *testing.T, start time.Time) *wallClock {
	t.Helper()
	c := &wallClock{now: start}
	oldNow, oldAfter := clockNow, clockAfter
	t.Cleanup(func() { clockNow, clockAfter = oldNow, oldAfter })
	clockNow, clockAfter = c.Now, c.After
	return c
}

func (c *wallClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *wallClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	w := wallWait{c.now.Add(d), make(chan time.Time, 1)}
	c.waits = append(c.waits, w)
	return w.ch
}

// runUntil moves the clock on, a second at a time and five minutes at most, until cond holds, as a real clock runs on. One move is
// not enough when Core reads the clock around it: a wait asked for the time left before the move then counts from the moved clock,
// and one asked for no time at all ends at the next move (#4862).
func (c *wallClock) runUntil(t *testing.T, cond func() bool) {
	t.Helper()
	last := c.Now().Add(5 * time.Minute)
	waitFor(t, func() bool {
		if cond() {
			return true
		}
		next := c.Now().Add(time.Second)
		if next.After(last) {
			next = last // set again all the same: it ends a wait asked for no time at all since
		}
		c.set(next)
		time.Sleep(10 * time.Millisecond) // five minutes of its clock take 3 s: a worker held up for less still sees its wait end
		return false
	})
}

// waitsFor says whether a wait ends at at: the sign that whoever asked for it is armed.
func (c *wallClock) waitsFor(at time.Time) bool { return c.waitsAt(at) > 0 }

// waitsAt is how many waits end at at.
func (c *wallClock) waitsAt(at time.Time) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, w := range c.waits {
		if w.at.Equal(at) {
			n++
		}
	}
	return n
}

// set moves the clock to at and fires every wait that ends by then.
func (c *wallClock) set(at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = at
	kept := c.waits[:0]
	for _, w := range c.waits {
		if w.at.After(at) {
			kept = append(kept, w)
			continue
		}
		w.ch <- at
	}
	c.waits = kept
}

// Scenario: an unlock ends at its own expiry, not at the next minute.
//
// GIVEN Core hosting pfB-DNS, its clock 15 s past a minute, and a domain unlocked for 30 s
// WHEN the clock reaches the expiry, 15 s before the next minute
// THEN the manifest holds no unlock and pfB-DNS blocks the domain again.
func TestATemporaryUnlockEndsAtItsOwnExpiryNotAtTheNextMinute(t *testing.T) {
	start := time.Unix(time.Now().Unix()/60*60+15, 0)
	clk := useWallClock(t, start)
	dir := scratchDir(t)
	set := blockingSet("locked.example")
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), set)
	storeDir := filepath.Join(dir, "store")
	if _, err := dnsbl.Publish(resources.Open(storeDir), set); err != nil {
		t.Fatal(err)
	}
	h := startDNSCore(t, dir, nil, "--resource-dir", storeDir)
	expires := start.Add(30 * time.Second)
	wantJSON(t, h.post("SetTemporaryUnlocks", `{"requestId":"un1","unlocks":[{"domain":"locked.example","type":"DNSBL","expires":`+
		strconv.FormatInt(expires.Unix(), 10)+`}]}`), 200, `{}`)
	waitFor(t, func() bool { return h.forwarded("locked.example") })

	clk.set(expires) // the waits were asked for before the Set answered and pfB-DNS forwarded
	waitFor(t, func() bool { return h.blocked("locked.example") })
	waitFor(t, func() bool { // the timer's undo republishes the manifest after pfB-DNS read the unlocks again
		got, err := dnsbl.Unlocks(resources.Open(storeDir))
		return err == nil && len(got) == 0
	})
}

// Scenario: an unlock ends at its own expiry while an Update runs.
//
// GIVEN Core hosting pfB-DNS and a domain unlocked for 30 s
// WHEN an Update starts and is still running as the clock reaches the expiry
// THEN pfB-DNS blocks the domain again before the Update ends.
func TestATemporaryUnlockEndsAtItsExpiryWhileAnUpdateRuns(t *testing.T) {
	holdQuarters(t)
	start := time.Unix(time.Now().Unix()/60*60+15, 0) // so that Core's minute clock does not wait for the expiry too
	clk := useWallClock(t, start)
	f := newFakeUpdate(t)
	dir := scratchDir(t)
	set := blockingSet("locked.example")
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), set)
	storeDir := filepath.Join(dir, "store")
	if _, err := dnsbl.Publish(resources.Open(storeDir), set); err != nil {
		t.Fatal(err)
	}
	h := startDNSCore(t, dir, nil, "--update-cmd", f.path, "--resource-dir", storeDir)
	expires := start.Add(30 * time.Second)
	wantJSON(t, h.post("SetTemporaryUnlocks", `{"requestId":"un1","unlocks":[{"domain":"locked.example","type":"DNSBL","expires":`+
		strconv.FormatInt(expires.Unix(), 10)+`}]}`), 200, `{}`)
	waitFor(t, func() bool { return h.forwarded("locked.example") })
	wantJSON(t, h.post("StartUpdate", `{"requestId":"u1","trigger":"manual"}`), 200, `{}`)
	t.Cleanup(func() { f.release(); h.waitFinished("manual") })

	waitFor(t, func() bool { return clk.waitsAt(expires) >= 2 }) // the ledger's wait and pfB-DNS's own, which the Update does not hold up
	clk.set(expires)
	clk.runUntil(t, func() bool { return h.blocked("locked.example") })
	var v updateView
	if got := h.post("GetUpdate", `{}`); got.status != 200 || json.Unmarshal(got.body, &v) != nil || !v.Running {
		t.Errorf("GetUpdate = %d %s; want the Update still running when the domain is blocked again", got.status, got.body)
	}
}

// Scenario: a Core that was down when an unlock expired ends it as it starts.
//
// GIVEN a domain unlocked for a minute through Core, and Core stopped
// WHEN Core starts again a minute after the expiry, with no wait of its clock ever ending
// THEN the manifest holds no unlock.
func TestACoreStartedAfterAnUnlocksExpiryEndsItAsItStarts(t *testing.T) {
	start := time.Unix(time.Now().Unix(), 0)
	clk := useWallClock(t, start)
	dir := scratchDir(t)
	storeDir := filepath.Join(dir, "store")
	store := resources.Open(storeDir)
	if _, err := dnsbl.Publish(store, blockingSet("locked.example")); err != nil {
		t.Fatal(err)
	}
	c := startCore(t, dir, "--resource-dir", storeDir)
	expires := start.Add(time.Minute)
	wantJSON(t, c.post("SetTemporaryUnlocks", `{"requestId":"un1","unlocks":[{"domain":"locked.example","type":"DNSBL","expires":`+
		strconv.FormatInt(expires.Unix(), 10)+`}]}`), 200, `{}`)
	if code := c.stop(); code != 0 {
		t.Fatalf("Core exited %d", code)
	}

	clk.mu.Lock()
	clk.now, clk.waits = expires.Add(time.Minute), nil // the waits the stopped Core asked for never end
	clk.mu.Unlock()
	startCore(t, dir, "--resource-dir", storeDir)
	waitFor(t, func() bool {
		got, err := dnsbl.Unlocks(store)
		return err == nil && len(got) == 0
	})
}

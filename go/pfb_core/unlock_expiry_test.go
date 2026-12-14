package main

import (
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
)

// issue #1508 (owner, 2026-12-14): each temporary unlock ends on its own at its expiry.

// Scenario: a running Core ends an unlock at its expiry, and pfB-DNS blocks the name again.
//
// GIVEN Core hosting pfB-DNS and a domain unlocked until a minute from now
// WHEN the clock reaches the expiry and the unlock's timer fires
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
		t.Fatalf("STUCK: the unlock's timer took no tick within the %v watchdog", watchdog)
	}
	waitFor(t, func() bool { return h.blocked("locked.example") })
	if got, err := dnsbl.Unlocks(resources.Open(storeDir)); err != nil || len(got) != 0 {
		t.Errorf("after the expiry the manifest unlocks %v (%v), want none", got, err)
	}
}

// Scenario: a Core that starts after an unlock's expiry never serves it, before any timer fires, and the snapshot a build
// writes from a set with unlocks bakes none in (pfB-DNS overlays the live ones).
//
// GIVEN a manifest and a snapshot written from one set, which unlocks live.example until a minute from now and past.example
// until a minute ago
// WHEN Core starts, with no wait of its clock ever ending
// THEN live.example resolves and past.example stays blocked.
func TestACoreStartedAfterAnExpiryNeverServesTheEndedUnlock(t *testing.T) {
	var now atomic.Int64
	now.Store(time.Now().Unix())
	oldNow, oldAfter := clockNow, clockAfter
	t.Cleanup(func() { clockNow, clockAfter = oldNow, oldAfter })
	clockNow = func() time.Time { return time.Unix(now.Load(), 0) }
	clockAfter = func(time.Duration) <-chan time.Time { return nil } // no timer fires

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

package main

import (
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
)

// issue #1508 (owner, 2026-12-14): each temporary unlock ends on its own at its expiry. temporary_test.go covers a running
// Core's timer.

// Scenario: a Core that starts after an unlock's expiry never serves it, before any timer fires, and the snapshot a build
// writes from a set with unlocks bakes none in (pfB-DNS overlays the live ones).
//
// GIVEN a manifest and a snapshot written from one set, which unlocks live.example until a minute from now and past.example
// until a minute ago
// WHEN Core starts, with no wait of its clock ever ending
// THEN live.example resolves and past.example stays blocked.
func TestACoreStartedAfterAnExpiryNeverServesTheEndedUnlock(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now) // never moved: no timer fires

	dir := scratchDir(t)
	set := blockingSet("live.example", "past.example")
	set.Unlock = []dnsbl.Unlock{{Domain: "live.example", Type: "DNSBL", Expires: now.Unix() + 60},
		{Domain: "past.example", Type: "DNSBL", Expires: now.Unix() - 60}}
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

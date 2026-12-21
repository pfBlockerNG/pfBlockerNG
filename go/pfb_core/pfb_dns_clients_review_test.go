package main

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// Scenario (#1617): a migration check is still running when the snapshot with the migrated policy is served. The check of that
// snapshot waits for it, and empties the bypass list.
func TestAMigrationCheckWaitsForTheOneRunning(t *testing.T) {
	r := newClientsRig(t, loadedAliases(nil), loadedSchedules(nil))
	if err := r.save(`{"dns":{"groupPolicy":true,"groupPolicyBypassList":[{"cidr":"127.0.0.1"}]}}`); err != nil {
		t.Fatal(err)
	}
	clients, _, err := r.store.BypassMigrated()
	if err != nil {
		t.Fatal(err)
	}
	r.h.migrating.Lock() // the check of the snapshot before, which returns without saving
	unlock := sync.OnceFunc(r.h.migrating.Unlock)
	t.Cleanup(unlock) // before the rig stops, which waits for the checks
	r.layers = []decider.Layer{{ID: settings.MigratedBypass, Bypass: true}}
	r.updateTo(clients)
	r.becomes(netip.MustParseAddr("127.0.0.1"), working, settings.MigratedBypass)
	time.Sleep(100 * time.Millisecond) // the served snapshot's check reaches the lock held
	unlock()
	waitFor(t, func() bool { return len(r.h.projection("dns")["groupPolicyBypassList"].([]any)) == 0 })
}

package main

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// Scenario (#1617): the policies were compiled while the aliases could not be read, then the aliases are read. A query before the
// next compile gets the policies that point at the aliases.
func TestAQueryAfterTheAliasesAreReadGetsTheirPolicies(t *testing.T) {
	r := newClientsRig(t, loadedAliases(consoles), loadedSchedules(workRanges))
	if err := r.save(strings.Replace(clientPolicies, `"schedule":"Work"`, `"schedule":""`, 1)); err != nil { // policiesOf asks at the time it is
		t.Fatal(err)
	}
	r.update()
	r.becomes(console, evening, "p.kids")
	text := r.h.clients.Load().text
	r.h.held.Store(&clientSections{platform.Aliases{Section: platform.Section{State: platform.Failed, Reason: "busy"}}, loadedSchedules(workRanges)})
	if c := r.h.compile(text, true); !c.early || slices.Contains(r.h.policiesOf(text, console), "p.kids") {
		t.Fatal("the policies compiled while the aliases are unread are not the early ones")
	}
	r.h.held.Store(&clientSections{loadedAliases(consoles), loadedSchedules(workRanges)})
	if got := r.h.policiesOf(text, console); !slices.Contains(got, "p.kids") {
		t.Errorf("the aliases are read, and console gets %v", got)
	}
}

// Scenario (#1617): a migration check is still running when the snapshot with the migrated policy is served. The check of that
// snapshot waits for it, and empties the bypass list.
func TestAMigrationCheckWaitsForTheOneRunning(t *testing.T) {
	r := newClientsRig(t, loadedAliases(nil), loadedSchedules(nil))
	if err := r.save(`{"dns":{"groupPolicy":true,"groupPolicyBypassList":[{"cidr":"127.0.0.1"}]}}`); err != nil {
		t.Fatal(err)
	}
	clients, err := r.store.BypassMigrated()
	if err != nil {
		t.Fatal(err)
	}
	r.h.migrating.Lock() // the check of the snapshot before, which returns without saving
	r.layers = []decider.Layer{{ID: settings.MigratedBypass, Bypass: true}}
	r.updateTo(clients)
	r.becomes(netip.MustParseAddr("127.0.0.1"), working, settings.MigratedBypass)
	time.Sleep(100 * time.Millisecond) // the served snapshot's check reaches the lock held
	r.h.migrating.Unlock()
	r.h.notices.Wait()
	if n := len(r.h.projection("dns")["groupPolicyBypassList"].([]any)); n != 0 {
		t.Errorf("the migrated policy is served, and the bypass list still holds %d entries", n)
	}
}

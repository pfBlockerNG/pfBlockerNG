package main

import (
	"net/netip"
	"slices"
	"strings"
	"sync"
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

// Scenario (#1617): neither the aliases nor the Schedules could be read, then the aliases are read. A query before the next compile
// gets a policy that needs only the aliases, though the Schedules are still unread.
func TestAQueryAfterTheAliasesAloneAreReadGetsTheirPolicies(t *testing.T) {
	r := newClientsRig(t, loadedAliases(consoles), loadedSchedules(workRanges))
	if err := r.save(strings.Replace(clientPolicies, `"schedule":"Work"`, `"schedule":""`, 1)); err != nil { // policiesOf asks at the time it is
		t.Fatal(err)
	}
	r.update()
	r.becomes(console, evening, "p.kids")
	text := r.h.clients.Load().text
	unread := platform.Section{State: platform.Failed, Reason: "busy"}
	r.h.held.Store(&clientSections{platform.Aliases{Section: unread}, platform.Schedules{Section: unread}})
	if c := r.h.compile(text, true); !c.early || slices.Contains(r.h.policiesOf(text, console), "p.kids") {
		t.Fatal("the policies compiled while the platform is unread are not the early ones")
	}
	r.h.held.Store(&clientSections{loadedAliases(consoles), platform.Schedules{Section: unread}})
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

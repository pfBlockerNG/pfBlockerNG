package main

import (
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// Scenario: the takeover changes while it lasts (pfB-DNS serves another interface), so Ups record one takeover and then the other while
// pfSense may be regenerating Unbound. A hook reading the record at that moment finds the old one or the new one, whole, under the
// Outpost's lock: never a record it cannot read, which would move nothing and give Unbound the port pfB-DNS holds.
func TestATakeoverRecordThatChangesIsAlwaysReadWhole(t *testing.T) {
	p := &fakePlatform{mode: "unbound", port: freePort(t)}
	l := newTestListeners(t, p)
	askHeld(t, l, link.ListenersUp)
	records := []string{liveRecord, `{"interfaces":["lo0","lan"],"port":"5353","loopback":"127.0.0.1"}`}

	var stop atomic.Bool
	var torn, unlocked atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			if b, err := os.ReadFile(l.taken); err != nil || (string(b) != records[0] && string(b) != records[1]) {
				torn.Add(1)
			} else if !locked(t, l.taken+".lock") {
				unlocked.Add(1)
			}
		}
	}()
	for i := range 200 {
		p.mu.Lock()
		p.ifs = []string{"lo0 lan", "lo0"}[i%2]
		p.mu.Unlock()
		askHeld(t, l, link.ListenersUp)
	}
	stop.Store(true)
	wg.Wait()

	if n := torn.Load(); n != 0 {
		t.Errorf("a hook read the takeover record %d times missing or torn while it changed", n)
	}
	if n := unlocked.Load(); n != 0 {
		t.Errorf("a hook found the takeover record %d times without the Outpost's lock", n)
	}
}

// Scenario: pfSense grants the moved Resolver's clients for every interface pfB-DNS serves, so the takeover names the interfaces of each
// TLS transport the plan serves beside the plain DNS ones, once each, and none of a transport it does not serve.
func TestTheTakeoverNamesTheInterfacesOfEachTLSTransportServed(t *testing.T) {
	in := inputs{PfbDNS: dnslisten.Settings{"interfaces": "lan", "dotInterfaces": "opt1 lan", "dohInterfaces": "opt2", "doqInterfaces": "opt3"}}
	plan := &dnslisten.Plan{TLS: map[string]bool{"dot": true, "doq": true}}

	if got, want := takeoverOf(in, plan).Interfaces, []string{"lan", "opt1", "opt3"}; !slices.Equal(got, want) {
		t.Errorf("the takeover names %q, want %q", got, want)
	}
}

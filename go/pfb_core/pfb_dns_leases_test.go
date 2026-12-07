// mergeLeases decides what one address family serves after a read of Kea's leases (#4419).
package main

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/local"
)

// Scenario: a family's reads over time, each step's cache and log line checked: the leases last read are kept while reads fail,
// up to dnsLeaseKept after that read; each change of state is logged once; a good read serves again.
func TestALeaseFamilyKeepsItsLastReadWhileReadsFailUpToTheBound(t *testing.T) {
	printer := []local.Lease{{Hostname: "printer", Addr: netip.MustParseAddr("192.168.1.50")}}
	busy := errors.New("busy")
	t0 := time.Unix(2_000_000_000, 0)
	var c leaseCache
	for _, step := range []struct {
		name  string
		read  local.FamilyRead
		at    time.Duration
		serve []local.Lease
		log   string // a part of the line logged; "" for none
	}{
		{"a good read", local.FamilyRead{From: "s", Leases: printer}, 0, printer, ""},
		{"the first failed read keeps the leases", local.FamilyRead{From: "s", Err: busy}, time.Minute, printer, "cannot be read: busy; the leases last read are served"},
		{"a later failed read is not logged again", local.FamilyRead{From: "s", Err: busy}, 2 * time.Minute, printer, ""},
		{"at the bound the leases are still served", local.FamilyRead{From: "s", Err: busy}, dnsLeaseKept, printer, ""},
		{"past the bound they are dropped", local.FamilyRead{From: "s", Err: busy}, dnsLeaseKept + time.Minute, nil, "are no longer served"},
		{"the drop is logged once", local.FamilyRead{From: "s", Err: busy}, dnsLeaseKept + 2*time.Minute, nil, ""},
		{"a good read serves again", local.FamilyRead{From: "s", Leases: printer}, dnsLeaseKept + 3*time.Minute, printer, "read again"},
		{"an empty good read serves nothing", local.FamilyRead{From: "s"}, dnsLeaseKept + 4*time.Minute, nil, ""},
	} {
		var line string
		c, line = mergeLeases(c, step.read, t0.Add(step.at), "IPv4")
		if !slices.Equal(c.leases, step.serve) {
			t.Errorf("%s: serves %v, want %v", step.name, c.leases, step.serve)
		}
		if (step.log == "") != (line == "") || !strings.Contains(line, step.log) {
			t.Errorf("%s: logged %q, want a line with %q", step.name, line, step.log)
		}
	}
}

// Scenario: a family that never read well logs its failure once and never logs a drop; a failure after the paths changed drops
// the leases read from the old ones and logs the new failure.
func TestALeaseFamilyWithNoGoodReadOrNewPathsServesNothing(t *testing.T) {
	busy := errors.New("busy")
	t0 := time.Unix(2_000_000_000, 0)
	var c leaseCache
	var lines []string
	for i := range 3 {
		var line string
		c, line = mergeLeases(c, local.FamilyRead{From: "s", Err: busy}, t0.Add(time.Duration(i)*dnsLeaseKept), "IPv6")
		if line != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) != 1 || !strings.Contains(lines[0], "IPv6 leases cannot be read: busy") || c.leases != nil {
		t.Errorf("a family that never read well logged %q and serves %v, want one failure line and nothing served", lines, c.leases)
	}

	c, _ = mergeLeases(leaseCache{}, local.FamilyRead{From: "old", Leases: []local.Lease{{Hostname: "a", Addr: netip.MustParseAddr("fd00::1")}}}, t0, "IPv6")
	c, line := mergeLeases(c, local.FamilyRead{From: "new", Err: busy}, t0.Add(time.Minute), "IPv6")
	if c.leases != nil || c.from != "new" || !strings.Contains(line, "cannot be read: busy") {
		t.Errorf("after the paths changed: serves %v from %q, logged %q; want nothing from \"new\" and the failure logged", c.leases, c.from, line)
	}
}

// Scenario (#4419 review): a family failing on Kea's old paths whose first read from new paths is good logs no recovery: nothing
// on these paths failed.
func TestAGoodFirstReadFromNewPathsLogsNoRecovery(t *testing.T) {
	c := leaseCache{from: "old", failing: true}
	c, line := mergeLeases(c, local.FamilyRead{From: "new"}, time.Unix(2_000_000_000, 0), "IPv4")
	if line != "" || c.from != "new" || c.failing {
		t.Errorf("logged %q, cache from %q failing %t; want no line and a good cache from \"new\"", line, c.from, c.failing)
	}
}

// Scenario (#4419 review): after a good read that found no leases, the first failure does not claim leases are served.
func TestAFailureAfterAnEmptyReadClaimsNoLeasesServed(t *testing.T) {
	t0 := time.Unix(2_000_000_000, 0)
	c, _ := mergeLeases(leaseCache{}, local.FamilyRead{From: "s"}, t0, "IPv4")
	_, line := mergeLeases(c, local.FamilyRead{From: "s", Err: errors.New("busy")}, t0.Add(time.Minute), "IPv4")
	if !strings.Contains(line, "IPv4 leases cannot be read: busy") || strings.Contains(line, "served") {
		t.Errorf("logged %q, want the failure without a claim that leases are served", line)
	}
}

// Scenario (#4419 review): past the bound, nothing is served and nothing is claimed. A family whose last good read found no
// leases logs no drop; a family whose first failure comes past the bound drops its leases at once, logging the failure only.
func TestPastTheBoundNoLeasesAreServedOrClaimed(t *testing.T) {
	busy := local.FamilyRead{From: "s", Err: errors.New("busy")}
	t0 := time.Unix(2_000_000_000, 0)

	c, _ := mergeLeases(leaseCache{}, local.FamilyRead{From: "s"}, t0, "IPv4")
	c, _ = mergeLeases(c, busy, t0.Add(time.Minute), "IPv4")
	if _, line := mergeLeases(c, busy, t0.Add(dnsLeaseKept+time.Minute), "IPv4"); line != "" {
		t.Errorf("an empty cache past the bound logged %q, want nothing: no leases were served", line)
	}

	printer := []local.Lease{{Hostname: "printer", Addr: netip.MustParseAddr("192.168.1.50")}}
	c, _ = mergeLeases(leaseCache{}, local.FamilyRead{From: "s", Leases: printer}, t0, "IPv4")
	c, line := mergeLeases(c, busy, t0.Add(dnsLeaseKept+time.Minute), "IPv4")
	if c.leases != nil || !strings.Contains(line, "cannot be read") || strings.Contains(line, "are served") {
		t.Errorf("a first failure past the bound serves %v and logged %q; want nothing served and no claim that leases are served",
			c.leases, line)
	}
}

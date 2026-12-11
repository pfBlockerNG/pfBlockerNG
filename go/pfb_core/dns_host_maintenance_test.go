package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Issue #4599 (owner, 2026-12-11): the PHP tick's PlatformChanged is Core's own wake of pfB-DNS on its quarter-hour
// maintenance lane. After the maintenance job ran (it rewrites a renewed Resolver certificate, #3515), pfB-DNS reads the
// platform document again with no notice from the Outpost: a new Listen Port the maintenance job published is served (a wake
// before the job ran would read the facts it had not written yet).
func TestTheQuarterHourMaintenanceHasPfbDNSReadThePlatformAgain(t *testing.T) {
	q := holdQuarters(t)
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	f := newFakeUpdate(t)
	program := t.TempDir()
	maint := maintenanceTestProgram(t, program, "exit 1") // rewritten below, once the adapter's folder is known
	h := startDNSCore(t, dir, nil, "--update-cmd", f.path, "--maintenance-cmd", maint)
	waitFor(t, func() bool { return q.armed.Load() == 1 })
	facts := filepath.Join(h.adapter.dir, "facts")
	before, err := os.ReadFile(facts)
	if err != nil {
		t.Fatal(err)
	}
	port := freeDNSPort(t)
	writeFacts(t, h.adapter, port, fakeResolver(t), nil) // staged for the maintenance job to publish
	if err := os.Rename(facts, facts+".next"); err != nil {
		t.Fatal(err)
	}
	replaceFile(t, facts, string(before), 0o600)
	maintenanceTestProgram(t, program, "mv '"+facts+".next' '"+facts+"'")
	want := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)).String()
	if strings.Contains(h.stderr.String(), "listening udp+tcp "+want) {
		t.Fatalf("before the quarter hour pfB-DNS already listens on %s", want)
	}

	select {
	case q.fire <- time.Now():
	case <-time.After(watchdog):
		t.Fatalf("STUCK: the scheduler loop did not take the quarter hour within the %v watchdog", watchdog)
	}

	waitFor(t, func() bool { return strings.Contains(h.stderr.String(), "listening udp+tcp "+want) })
}

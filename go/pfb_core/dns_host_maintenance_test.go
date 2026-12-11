package main

import (
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Issue #4599 (owner, 2026-12-11): the PHP tick's PlatformChanged is Core's own wake of pfB-DNS on its quarter-hour
// maintenance lane. After the maintenance job ran (it rewrites a renewed Resolver certificate, #3515), pfB-DNS reads the
// platform document again with no notice from the Outpost: a new Listen Port is served.
func TestTheQuarterHourMaintenanceHasPfbDNSReadThePlatformAgain(t *testing.T) {
	q := holdQuarters(t)
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	f := newFakeUpdate(t)
	maint := maintenanceTestProgram(t, t.TempDir(), "exit 0")
	h := startDNSCore(t, dir, nil, "--update-cmd", f.path, "--maintenance-cmd", maint)
	waitFor(t, func() bool { return q.armed.Load() == 1 })
	port := freeDNSPort(t)
	writeFacts(t, h.adapter, port, fakeResolver(t), nil)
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

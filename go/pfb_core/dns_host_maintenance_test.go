package main

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
)

// Issue #4599 (owner, 2026-12-11): the PHP tick's PlatformChanged is Core's own wake of pfB-DNS on its quarter-hour
// maintenance lane. After the maintenance job ran (it rewrites a renewed Resolver certificate, #3515), pfB-DNS reconfigures
// with no notice from the Outpost. On pfSense the Outpost serves the platform document from its own reads (every five minutes,
// with its own PlatformChanged), so the wake's work there is the certificate; here the test adapter serves the facts the job
// wrote, which shows the wake comes after the run: a new Listen Port the job published is served.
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
	port := freeport.Get(t)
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

// Issue #4623: a policy change that reached config.xml with no SettingsChanged (a config-history revert, a restore, a script, a
// page save whose notice failed) is served once the quarter hour has read the settings again. The scheduler's off check and the
// maintenance gate each read them before the job runs, so the job finds Core at config.xml's revision and sends no notice (the
// job here sends none); pfB-DNS must still serve what the store now holds, whichever read took the change in.
func TestAQuarterHourServesAPolicyChangeCoreWasNotToldAbout(t *testing.T) {
	q := holdQuarters(t)
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	f := newFakeUpdate(t)
	program := t.TempDir()
	ran := filepath.Join(program, "ran")
	maint := maintenanceTestProgram(t, program, "touch '"+ran+"'")
	h := startDNSCore(t, dir, nil, "--update-cmd", f.path, "--maintenance-cmd", maint)
	waitFor(t, func() bool { return q.armed.Load() == 1 })
	if got := h.ask("v6.example", dnsmessage.TypeAAAA); len(got) != 1 || got[0] != upstreamAAAA {
		t.Fatalf("before the change the AAAA of v6.example = %v, want the forwarded [%v]", got, upstreamAAAA)
	}
	// Given config.xml now holds noAAAA for v6.example at revision 2, and nothing told Core
	h.adapter.reply(dnsReadReply(t, 2, map[string]any{"noAaaa": true, "noAaaaList": []any{map[string]any{"domain": "v6.example"}}}, nil))

	// When the quarter-hour maintenance runs
	select {
	case q.fire <- time.Now():
	case <-time.After(watchdog):
		t.Fatalf("STUCK: the scheduler loop did not take the quarter hour within the %v watchdog", watchdog)
	}
	waitFor(t, func() bool { _, err := os.Stat(ran); return err == nil })

	// Then pfB-DNS serves the noAAAA list the store now holds
	waitFor(t, func() bool { return len(h.ask("v6.example", dnsmessage.TypeAAAA)) == 0 })
}

// Issue #4623: an untold change to what pfB-DNS listens with (here Standalone mode on a new port) is served after any read that
// moves Core's settings, also one no wake follows: with scheduled work switched off, the quarter hour reads the settings again
// (the scheduler's off check, the maintenance gate) and the gate then skips its job, so no wake tells pfB-DNS.
func TestARevisionReadWithNoWakeStillReconfiguresPfbDNS(t *testing.T) {
	q := holdQuarters(t)
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	f := newFakeUpdate(t)
	program := t.TempDir()
	ran := filepath.Join(program, "ran")
	maint := maintenanceTestProgram(t, program, "touch '"+ran+"'")
	h := startDNSCore(t, dir, nil, "--update-cmd", f.path, "--maintenance-cmd", maint)
	waitFor(t, func() bool { return q.armed.Load() == 1 })
	port := freeport.Get(t)
	want := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)).String()
	up, _ := plainUpstream(t) // Standalone forwards to the system's DNS servers
	writeFacts(t, h.adapter, port, fakeResolver(t), map[string]any{"system": map[string]any{"servers": []any{map[string]any{"address": up}}}})
	if strings.Contains(h.stderr.String(), "listening udp+tcp "+want) {
		t.Fatalf("before the change pfB-DNS already listens on %s", want)
	}
	// Given config.xml now holds pfB-DNS in Standalone mode with scheduled work switched off, at revision 2, and nothing told Core
	var reply struct {
		Version  int                       `json:"version"`
		Revision uint64                    `json:"revision"`
		Settings map[string]map[string]any `json:"settings"`
	}
	if err := json.Unmarshal([]byte(dnsReadReply(t, 2, nil, map[string]any{"mode": "standalone"})), &reply); err != nil {
		t.Fatal(err)
	}
	reply.Settings["maintenance"]["scheduledWorkDisabled"] = true
	b, err := json.Marshal(reply)
	if err != nil {
		t.Fatal(err)
	}
	h.adapter.reply(string(b))

	// When the quarter hour comes and maintenance skips its job
	select {
	case q.fire <- time.Now():
	case <-time.After(watchdog):
		t.Fatalf("STUCK: the scheduler loop did not take the quarter hour within the %v watchdog", watchdog)
	}
	waitFor(t, func() bool { return strings.Contains(h.stderr.String(), "maintenance skips its runs") })

	// Then pfB-DNS is reconfigured from the settings the gate read: it listens on the Standalone port
	waitFor(t, func() bool { return strings.Contains(h.stderr.String(), "listening udp+tcp "+want) })
	if _, err := os.Stat(ran); err == nil {
		t.Errorf("the maintenance job ran with scheduled work switched off")
	}
}

package main

import (
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
)

// reconfigure sends SettingsChanged and waits until the gateway reports the reconfigure generation it named applied: the gateway
// then serves what Core's settings and the platform's data make now.
func (h *dnsHost) reconfigure() uint64 {
	h.t.Helper()
	generation := h.told()
	waitFor(h.t, func() bool { return h.dnsStatus().Generation >= generation })
	return generation
}

// Scenario (#4303): SettingsChanged answers at once, naming the reconfigure generation it started; the gateway's status reports
// that generation applied only once the gateway serves what the reconfigure made (a new Listen Port here): an apply waits for it
// before it judges the gateway.
func TestTheStatusReportsTheGenerationSettingsChangedNamedOnlyOnceItsListenersServe(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	h := startDNSCore(t, dir, nil)
	port := freeport.Get(t)
	writeFacts(t, h.adapter, port, fakeResolver(t), nil)

	generation := h.reconfigure()
	want := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)).String()
	if !strings.Contains(h.stderr.String(), "listening udp+tcp "+want) {
		t.Errorf("generation %d reported applied before its listener %s served:\n%s", generation, want, h.stderr.String())
	}
}

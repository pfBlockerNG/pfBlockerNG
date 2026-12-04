package main

import (
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ctlGeneration is the reconfigure generation the gateway's applied status reports; false while no status can be read.
func (h *dnsHost) ctlGeneration() (uint64, bool) {
	c, err := net.DialTimeout("unix", filepath.Join(h.dir, "ctl", "ctl.sock"), time.Second)
	if err != nil {
		return 0, false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte{0xff, 0xff, 0xff, 0xfa}); err != nil {
		return 0, false
	}
	wire, _ := io.ReadAll(c)
	line, _, ok := strings.Cut(string(wire), "\n")
	var status struct {
		Generation uint64 `json:"generation"`
	}
	if !ok || json.Unmarshal([]byte(line), &status) != nil {
		return 0, false
	}
	return status.Generation, true
}

// reconfigure sends SettingsChanged and waits until the gateway reports the reconfigure generation it named applied: the gateway
// then serves what Core's settings and the platform's data make now.
func (h *dnsHost) reconfigure() uint64 {
	h.t.Helper()
	got := h.post("SettingsChanged", `{}`)
	var answer struct {
		DNSGeneration uint64 `json:"dnsGeneration"`
	}
	if got.status != 200 || json.Unmarshal(got.body, &answer) != nil || answer.DNSGeneration == 0 {
		h.t.Fatalf("SettingsChanged = %d %s, want a dnsGeneration", got.status, got.body)
	}
	waitFor(h.t, func() bool { g, ok := h.ctlGeneration(); return ok && g >= answer.DNSGeneration })
	return answer.DNSGeneration
}

// Scenario (#4303): SettingsChanged answers at once, naming the reconfigure generation it started; the gateway's status reports
// that generation applied only once the gateway serves what the reconfigure made (a new Listen Port here): an apply waits for it
// before it judges the gateway.
func TestTheStatusReportsTheGenerationSettingsChangedNamedOnlyOnceItsListenersServe(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	h := startDNSCore(t, dir, nil)
	port := freeDNSPort(t)
	writeFacts(t, h.adapter, port, fakeResolver(t), nil)

	generation := h.reconfigure()
	want := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)).String()
	if !strings.Contains(h.stderr.String(), "listening udp+tcp "+want) {
		t.Errorf("generation %d reported applied before its listener %s served:\n%s", generation, want, h.stderr.String())
	}
}

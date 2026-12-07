package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// Scenario (#4459 review): a bypass names a client address with no zone, the key its queries are matched on.
// Given DNSBL Control on,
// When AddBypass names the client as fe80::1%eth0,
// Then the call answers 400 on ip.
func TestABypassOfAZonedAddressIsRefused(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	h := startDNSCore(t, dir, map[string]any{"control": true})
	got := h.control("AddBypass", `,"ip":"fe80::1%eth0"`)
	if got.status != 400 || !strings.Contains(string(got.body), `"field":"ip"`) {
		t.Errorf(`AddBypass "fe80::1%%eth0" = %d %s; want 400 on ip`, got.status, got.body)
	}
}

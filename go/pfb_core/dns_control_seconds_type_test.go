package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// Scenario (#4459 light review): a lifetime of the wrong JSON type is refused for its type, not for its range.
// Given DNSBL Control on,
// When DNSBLDisable gets "seconds": "30",
// Then the call answers 400 naming seconds as "must be a JSON int".
func TestALifetimeOfTheWrongTypeIsRefusedForItsType(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	h := startDNSCore(t, dir, map[string]any{"control": true})
	got := h.control("DNSBLDisable", `,"seconds":"30"`)
	if got.status != 400 || !strings.Contains(string(got.body), `"field":"seconds","message":"must be a JSON int"`) {
		t.Errorf(`DNSBLDisable "seconds": "30" = %d %s; want 400 with seconds "must be a JSON int"`, got.status, got.body)
	}
}

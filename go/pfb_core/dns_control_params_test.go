package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// Scenario (#4459 review): a bypass names the client by the key its queries are matched on, and a lifetime is a number or absent.
// Given DNSBL Control on and a listed name blocked for the client 127.0.0.1 (a Core each),
// When DNSBLDisable gets "seconds": null, or AddBypass names the client as the IPv4-mapped ::ffff:127.0.0.1,
// Then the null lifetime is refused as invalid with blocking left on, and the mapped bypass bypasses the client.
func TestABypassMatchesAMappedClientAndANullLifetimeIsRefused(t *testing.T) {
	start := func(t *testing.T) *dnsHost {
		dir := scratchDir(t)
		writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
		return startDNSCore(t, dir, map[string]any{"control": true})
	}
	t.Run("null lifetime", func(t *testing.T) {
		h := start(t)
		got := h.control("DNSBLDisable", `,"seconds":null`)
		if got.status != 400 || !strings.Contains(string(got.body), `"field":"seconds"`) || !h.blocked("blocked-a.example") {
			t.Errorf(`DNSBLDisable "seconds": null = %d %s; want 400 on seconds and blocking on`, got.status, got.body)
		}
	})
	t.Run("mapped client", func(t *testing.T) {
		h := start(t)
		if got := h.control("AddBypass", `,"ip":"::ffff:127.0.0.1"`); got.status != 200 || h.blocked("blocked-a.example") {
			t.Errorf("AddBypass ::ffff:127.0.0.1 = %d %s; want 127.0.0.1 bypassed", got.status, got.body)
		}
	})
}

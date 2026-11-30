package update

import (
	"context"
	"os"
	"testing"
)

// Turning DNSBL off removes a temp file an interrupted snapshot write left, too.
func TestTurningDNSBLOffRemovesTheSnapshotTempFile(t *testing.T) {
	t.Parallel()
	s := snapshotTree(t)
	staged(t, s, "Ads", "ads.example")
	settings := snapshotSettings([]any{dnsblGroup("G", "unbound", "", dnsblFeed("Ads", "enabled", "deny"))})
	settings["policy/dnsbl"]["enabled"] = false
	if err := os.WriteFile(s.Snapshot+".tmp", []byte("interrupted"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Build(context.Background(), DNSBLInput{Settings: settings}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.Snapshot + ".tmp"); !os.IsNotExist(err) {
		t.Errorf("DNSBL is off, yet the snapshot temp file stays: %v", err)
	}
}

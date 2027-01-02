package decider

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUpgradeRecognizesLegacyFallbackWhenDamageLooksLikeV3(t *testing.T) {
	legacy, err := os.ReadFile(filepath.Join("..", "..", "testdata", "dnsbl-snapshot.v2"))
	if err != nil {
		t.Fatal(err)
	}
	state := t.TempDir()
	path := filepath.Join(state, "dnsbl.snapshot")
	fallback := path + previousSuffix
	if err := os.WriteFile(fallback, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	// A damaged version byte can make an old file look current before verification.
	legacy[len(snapshotMagic)+3] = byte(snapshotVersion)
	if err := os.WriteFile(path, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := LegacySnapshot(path); got != fallback {
		t.Errorf("legacy snapshot for an active file with a damaged version byte = %q, want %q", got, fallback)
	}
}

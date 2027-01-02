package decider

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/zeebo/xxh3"
)

func TestUpgradeDistinguishesADamagedVersionFromAnIntactNewerFile(t *testing.T) {
	legacy, err := os.ReadFile(filepath.Join("..", "..", "testdata", "dnsbl-snapshot.v2"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	fallback := path + previousSuffix
	if err := os.WriteFile(fallback, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	legacy[len(snapshotMagic)+3] ^= 4
	if err := os.WriteFile(path, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := LegacySnapshot(path); got != fallback {
		t.Errorf("legacy fallback for a damaged version byte = %q, want %q", got, fallback)
	}

	body := legacy[:len(legacy)-16]
	digest := xxh3.Hash128(body).Bytes()
	copy(legacy[len(body):], digest[:])
	if err := os.WriteFile(path, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := LegacySnapshot(path); got != "" {
		t.Errorf("legacy fallback for an intact newer file = %q, want no downgrade", got)
	}
	if err := CheckSnapshot(path); err == nil {
		t.Error("the reader accepted an intact file carrying a newer version")
	}
}

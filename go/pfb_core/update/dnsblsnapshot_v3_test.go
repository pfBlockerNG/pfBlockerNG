package update

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

func TestUpgradeRejectsAnOldPreparedSnapshotWithAMatchingReceipt(t *testing.T) {
	s := dnsblTree(t)
	state := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	s.Snapshot = filepath.Join(state, "dnsbl.snapshot")
	prepared := s.Snapshot + preparedDNSBLSuffix
	receipt := prepared + preparedDNSBLInputs
	copyFixture := func(version, target string) {
		t.Helper()
		data, err := os.ReadFile(filepath.Join("..", "testdata", "dnsbl-snapshot."+version))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	copyFixture("v1", s.Snapshot)
	copyFixture("v2", prepared)
	var saved settings.Snapshot
	for id, values := range clientSettings(t, "") {
		saved.Projections = append(saved.Projections, settings.ProjectionValue{ResourceID: "settings/" + id, Value: values})
	}
	if _, err := dnsbl.Publish(s.Store, publishedFeeds()); err != nil {
		t.Fatal(err)
	}
	key, err := dnsblPreparationKey(s.Snapshot, s.ListDir, s.SafeSearchDir, s.Store, dnsblUpgradeSettings(saved))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(receipt, []byte(key), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RebuildDNSBLSnapshot(t.Context(), state, s.ListDir, s.SafeSearchDir, s.Snapshot, s.Store, saved); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(s.Snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(got, []byte("pfbDNSBL\x00\x00\x00\x03")) {
		t.Errorf("live header = %x, want v3 rebuilt from the published manifest", got[:min(12, len(got))])
	}
	if err := decider.CheckSnapshot(s.Snapshot); err != nil {
		t.Errorf("rebuilt snapshot failed verification: %v", err)
	}
	for _, path := range []string{prepared, receipt} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("%s after rebuild: %v, want absence", path, err)
		}
	}
}

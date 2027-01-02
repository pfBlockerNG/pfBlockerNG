package update

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

func TestSnapshotUpgradePreservesPublishedBodiesWhenTheIndexIsDamaged(t *testing.T) {
	for _, prepare := range []bool{false, true} {
		name := "startup"
		if prepare {
			name = "prepare"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			s := dnsblTree(t)
			storeDir := filepath.Join(dir, "store")
			store := resources.Open(storeDir)
			if _, err := dnsbl.Publish(store, publishedFeeds()); err != nil {
				t.Fatal(err)
			}
			files, err := filepath.Glob(filepath.Join(storeDir, "*.body"))
			if err != nil || len(files) == 0 {
				t.Fatalf("published bodies = %v, error %v, want files", files, err)
			}
			known := map[string][]byte{}
			for _, name := range files {
				known[name], err = os.ReadFile(name)
				if err != nil {
					t.Fatal(err)
				}
			}
			index := filepath.Join(storeDir, "index.json")
			known[index] = []byte("{")
			if err := os.WriteFile(index, known[index], 0o600); err != nil {
				t.Fatal(err)
			}
			legacy, err := os.ReadFile(filepath.Join("..", "testdata", "dnsbl-snapshot.v2"))
			if err != nil {
				t.Fatal(err)
			}
			state := filepath.Join(dir, "state")
			if err := os.Mkdir(state, 0o700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(state, "dnsbl.snapshot")
			if err := os.WriteFile(path, legacy, 0o600); err != nil {
				t.Fatal(err)
			}
			var settingsSnapshot settings.Snapshot
			for id, values := range clientSettings(t, "") {
				settingsSnapshot.Projections = append(settingsSnapshot.Projections, settings.ProjectionValue{ResourceID: "settings/" + id, Value: values})
			}
			upgrade := RebuildDNSBLSnapshot
			if prepare {
				upgrade = PrepareDNSBLSnapshot
			}
			if err := upgrade(t.Context(), state, s.ListDir, s.SafeSearchDir, path, store, settingsSnapshot); !errors.Is(err, resources.ErrUnavailable) {
				t.Errorf("upgrade error = %v, want an unavailable published resource index", err)
			}
			for name, want := range known {
				if got, err := os.ReadFile(name); err != nil || !bytes.Equal(got, want) {
					t.Errorf("%s after failed upgrade = %d bytes, error %v, want original %d bytes", filepath.Base(name), len(got), err, len(want))
				}
			}
		})
	}
}

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
)

func TestUpgradeRebuildsWhileTheOldCoreServesItsPreviousSnapshot(t *testing.T) {
	for _, damaged := range []bool{false, true} {
		name := "missing active"
		if damaged {
			name = "damaged active header"
		}
		t.Run(name, func(t *testing.T) {
			dir := scratchDir(t)
			state := filepath.Join(dir, "state")
			path := filepath.Join(state, snapshotFile)
			legacy, err := os.ReadFile(filepath.Join("testdata", "dnsbl-snapshot.v2"))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(state, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path+".previous", legacy, 0o600); err != nil {
				t.Fatal(err)
			}
			if damaged {
				if err := os.WriteFile(path, []byte("damaged snapshot"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			resourceDir := filepath.Join(dir, "resources")
			if _, err := dnsbl.Publish(resources.Open(resourceDir), blockingSet("replacement.example")); err != nil {
				t.Fatal(err)
			}

			var log bytes.Buffer
			if ret := run(t.Context(), []string{"--prepare-dnsbl-snapshot", "--state-dir", state,
				"--db-dir", filepath.Join(dir, "db"), "--resource-dir", resourceDir,
				"--settings-file", filepath.Join(dir, "missing-settings")}, &log); ret != 1 {
				t.Errorf("prepare without settings exited %d, want 1 while the previous snapshot needs rebuilding: %s", ret, &log)
			}
			h := startDNSCore(t, dir, nil, "--resource-dir", resourceDir)
			if !h.blocked("replacement.example") {
				t.Error("startup did not serve the local replacement for the older fallback")
			}
			if got, err := os.ReadFile(path + ".previous"); err != nil || !bytes.Equal(got, legacy) {
				t.Errorf("legacy fallback after rebuild = %d bytes, error %v, want the original %d bytes", len(got), err, len(legacy))
			}
		})
	}
}

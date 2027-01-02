package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
)

func TestCoreRebuildsGenuineLegacyDNSBLSnapshotsAsV3(t *testing.T) {
	for _, version := range []uint32{1, 2} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			dir := scratchDir(t)
			path := filepath.Join(dir, "state", snapshotFile)
			fixture := filepath.Join("testdata", fmt.Sprintf("dnsbl-snapshot.v%d", version))
			legacy, err := os.ReadFile(fixture)
			if err != nil {
				t.Fatal(err)
			}
			if got := dnsblVersion(t, legacy); got != version {
				t.Fatalf("fixture %s has version %d, want %d", fixture, got, version)
			}
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{path, path + ".previous"} {
				if err := os.WriteFile(name, legacy, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := decider.CheckSnapshot(path); err == nil {
				t.Errorf("the Vellum reader accepted legacy snapshot v%d", version)
			}
			resourceDir := filepath.Join(dir, "resources")
			set := blockingSet("||rules.example^$denyallow=skip.rules.example",
				`/(^|\.)ad[sx]\.other\.example$/$denyallow=ads.other.example`)
			if _, err := dnsbl.Publish(resources.Open(resourceDir), set); err != nil {
				t.Fatal(err)
			}

			h := startDNSCore(t, dir, nil, "--resource-dir", resourceDir)
			for _, query := range []struct {
				name  string
				block bool
			}{
				{"rules.example", true},
				{"child.rules.example", true},
				{"skip.rules.example", false},
				{"child.skip.rules.example", false},
				{"adx.other.example", true},
				{"ads.other.example", false},
				{"legacy-only.example", false},
			} {
				if got := h.blocked(query.name); got != query.block {
					t.Errorf("%s blocked = %t, want %t after v%d rebuild", query.name, got, query.block, version)
				}
			}
			newFile, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if got := dnsblVersion(t, newFile); got != 3 {
				t.Errorf("rebuild left version %d, want 3", got)
			}
			if err := decider.CheckSnapshot(path); err != nil {
				t.Errorf("v3 snapshot did not pass verification: %v", err)
			}
		})
	}
}

func dnsblVersion(t *testing.T, data []byte) uint32 {
	t.Helper()
	const magic = "pfbDNSBL"
	if len(data) < len(magic)+4 || string(data[:len(magic)]) != magic {
		t.Fatalf("invalid DNSBL snapshot header in %d bytes", len(data))
	}
	return binary.BigEndian.Uint32(data[len(magic):])
}

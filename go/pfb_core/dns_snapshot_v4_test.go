package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
)

func dnsblVersion(t *testing.T, data []byte) uint32 {
	t.Helper()
	const magic = "pfbDNSBL"
	if len(data) < len(magic)+4 || string(data[:len(magic)]) != magic {
		t.Fatalf("invalid DNSBL snapshot header in %d bytes", len(data))
	}
	return binary.BigEndian.Uint32(data[len(magic):])
}

func TestCoreRebuildsGenuineLegacyDNSBLSnapshotsAsV4(t *testing.T) {
	for _, version := range []uint32{1, 2, 3} {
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
				t.Errorf("the v4 reader accepted legacy snapshot v%d", version)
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
			if got := dnsblVersion(t, newFile); got != 4 {
				t.Errorf("rebuild left version %d, want 4", got)
			}
			if err := decider.CheckSnapshot(path); err != nil {
				t.Errorf("v4 snapshot did not pass verification: %v", err)
			}
		})
	}
}

func TestPrepareV3SnapshotUpgradeToV4WithSavedDNSBLOff(t *testing.T) {
	dir := scratchDir(t)
	state := filepath.Join(dir, "state")
	path := filepath.Join(state, snapshotFile)
	legacy, err := os.ReadFile(filepath.Join("testdata", "dnsbl-snapshot.v3"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	for file, data := range map[string][]byte{
		path:                                     legacy,
		path + ".previous":                       legacy,
		filepath.Join(state, "dns.applied.json"): []byte(`{"policy/dnsbl":{"enabled":true}}`),
	} {
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	resourceDir := filepath.Join(dir, "resources")
	if _, err := dnsbl.Publish(resources.Open(resourceDir), blockingSet("prepared-v4.example")); err != nil {
		t.Fatal(err)
	}

	var reply struct {
		Settings map[string]json.RawMessage
	}
	if err := json.Unmarshal([]byte(dnsReadReply(t, 1, nil, nil)), &reply); err != nil {
		t.Fatal(err)
	}
	dnsblOff, err := json.Marshal(projectionDefaults(t, "policy/dnsbl", map[string]any{"enabled": false}))
	if err != nil {
		t.Fatal(err)
	}
	reply.Settings["policy/dnsbl"] = dnsblOff
	projections := make(map[string]map[string]json.RawMessage)
	for id, values := range reply.Settings {
		projections[id] = map[string]json.RawMessage{"values": values}
	}
	file, err := json.Marshal(map[string]any{"format": 1, "revision": 1, "projections": projections})
	if err != nil {
		t.Fatal(err)
	}
	settingsFile := filepath.Join(dir, "platform.json")
	if err := os.WriteFile(settingsFile, file, 0o600); err != nil {
		t.Fatal(err)
	}

	var log bytes.Buffer
	if ret := run(t.Context(), []string{
		"--prepare-dnsbl-snapshot",
		"--state-dir", state,
		"--db-dir", filepath.Join(dir, "db"),
		"--resource-dir", resourceDir,
		"--settings-file", settingsFile,
	}, &log); ret != 0 {
		t.Fatalf("--prepare-dnsbl-snapshot failed (exit %d): %s", ret, &log)
	}
	staged, err := os.ReadFile(path + ".prepared")
	if err != nil {
		t.Fatalf("read .prepared: %v", err)
	}
	if got := dnsblVersion(t, staged); got != 4 {
		t.Errorf(".prepared version = %d, want 4", got)
	}
	if err := decider.CheckSnapshot(path + ".prepared"); err != nil {
		t.Errorf(".prepared failed CheckSnapshot: %v", err)
	}

	h := startDNSCoreSaved(t, dir, map[string]map[string]any{"policy/dnsbl": {"enabled": false}}, "--resource-dir", resourceDir)
	if !h.blocked("prepared-v4.example") {
		t.Error("prepared-v4.example is not blocked, want DNSBL to continue until the Update that turns it off (#6100)")
	}
	if h.blocked("other.example") {
		t.Error("other.example is blocked, want it forwarded")
	}
	active, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := dnsblVersion(t, active); got != 4 {
		t.Errorf("active snapshot version = %d, want 4", got)
	}
}

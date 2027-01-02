package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zeebo/xxh3"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
)

func TestCoreRebuildsTheDNSBLSnapshotOnUpgrade(t *testing.T) {
	for _, missingBody := range []bool{false, true} {
		name := "published lists are present"
		if missingBody {
			name = "a published list is missing"
		}
		t.Run(name, func(t *testing.T) {
			dir := scratchDir(t)
			state := filepath.Join(dir, "state")
			path := filepath.Join(state, snapshotFile)
			const blocked = "blocked.example"
			const previousOnly = "previous.example"
			writeSnapshot(t, path, blockingSet(previousOnly))
			old, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			// The version is the only part read from the previous format.
			binary.BigEndian.PutUint32(old[len("pfbDNSBL"):], 1)
			data := old[:len(old)-16]
			digest := xxh3.Hash128(data).Bytes()
			old = append(data, digest[:]...)
			for _, file := range []string{path, path + ".previous"} {
				if err := os.WriteFile(file, old, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			resourceDir := filepath.Join(dir, "resources")
			store := resources.Open(resourceDir)
			set := blockingSet(blocked)
			if _, err := dnsbl.Publish(store, set); err != nil {
				t.Fatal(err)
			}
			if missingBody {
				if err := store.Remove(dnsbl.FeedPrefix + set.Feeds[0].Name); err != nil {
					t.Fatal(err)
				}
			}

			h := startDNSCore(t, dir, nil, "--resource-dir", resourceDir)
			if missingBody {
				got := h.post("SimulateTraffic", `{"target":"blocked.example","client":"192.0.2.7"}`)
				if got.status != 200 || !strings.Contains(string(got.body), `"rcode":"SERVFAIL"`) {
					t.Errorf("client got %d %s, want SERVFAIL while the old snapshot cannot be rebuilt", got.status, got.body)
				}
				if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, old) {
					t.Errorf("legacy snapshot after failed rebuild: %d bytes, error %v, want the original %d bytes", len(after), err, len(old))
				}
				return
			}
			current, previous := h.blocked(blocked), h.blocked(previousOnly)
			if !current || previous {
				t.Errorf("first answers did not use the published list: %s blocked = %t, %s blocked = %t", blocked, current, previousOnly, previous)
			}
			if err := decider.CheckSnapshot(path); err != nil {
				t.Errorf("snapshot after startup: %v, want the current format", err)
			}
		})
	}
}

// Given DNSBL turned off and saved, with no Update since (#6100), When Core starts after an upgrade with a snapshot of an older version, Then
// it rebuilds the snapshot: pfB-DNS still blocks by it until that Update, and would answer SERVFAIL to every query without one it can read.
func TestCoreRebuildsTheSnapshotWhileTurningDNSBLOffWaitsForAnUpdate(t *testing.T) {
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
	for file, data := range map[string][]byte{path: legacy, path + ".previous": legacy,
		filepath.Join(state, "dns.applied.json"): []byte(`{"policy/dnsbl":{"enabled":true}}`)} {
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	resourceDir := filepath.Join(dir, "resources")
	if _, err := dnsbl.Publish(resources.Open(resourceDir), blockingSet("blocked.example")); err != nil {
		t.Fatal(err)
	}

	h := startDNSCoreSaved(t, dir, map[string]map[string]any{"policy/dnsbl": {"enabled": false}}, "--resource-dir", resourceDir)

	if !h.blocked("blocked.example") {
		t.Error("blocked.example is not blocked, want DNSBL to go on until the Update that turns it off")
	}
	if h.blocked("other.example") {
		t.Error("other.example is blocked, want it forwarded")
	}
	if err := decider.CheckSnapshot(path); err != nil {
		t.Errorf("snapshot after startup: %v, want the current format", err)
	}
}

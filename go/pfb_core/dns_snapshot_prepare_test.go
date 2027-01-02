package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
)

func TestCurrentDNSBLSnapshotBypassesPreparationSettings(t *testing.T) {
	dir := scratchDir(t)
	state := filepath.Join(dir, "state")
	path := filepath.Join(state, snapshotFile)
	writeSnapshot(t, path, blockingSet("current.example"))
	var log bytes.Buffer
	if ret := run(t.Context(), []string{"--prepare-dnsbl-snapshot", "--state-dir", state,
		"--db-dir", filepath.Join(dir, "db"), "--resource-dir", filepath.Join(dir, "store"),
		"--settings-file", filepath.Join(dir, "unavailable")}, &log); ret != 0 {
		t.Errorf("current snapshot needs no settings handoff: exit %d: %s", ret, &log)
	}
	if err := decider.CheckSnapshot(path); err != nil {
		t.Fatal(err)
	}
}

func TestPrepareDNSBLSnapshotWhileCoreServes(t *testing.T) {
	for _, change := range []string{"none", "manifest", "settings", "missing list", "damaged preparation"} {
		t.Run(change, func(t *testing.T) {
			dir := scratchDir(t)
			state := filepath.Join(dir, "state")
			path := filepath.Join(state, snapshotFile)
			writeSnapshot(t, path, blockingSet("old.example"))
			legacy, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			binary.BigEndian.PutUint32(legacy[len("pfbDNSBL"):], 1)
			if err := os.WriteFile(path, legacy, 0o600); err != nil {
				t.Fatal(err)
			}

			resourceDir := filepath.Join(dir, "resources")
			store := resources.Open(resourceDir)
			const preparedName = "prepared.example"
			set := blockingSet(preparedName)
			if _, err := dnsbl.Publish(store, set); err != nil {
				t.Fatal(err)
			}
			if change == "missing list" {
				if err := store.Remove(dnsbl.FeedPrefix + set.Feeds[0].Name); err != nil {
					t.Fatal(err)
				}
			}

			var reply struct {
				Settings map[string]json.RawMessage
			}
			if err := json.Unmarshal([]byte(dnsReadReply(t, 1, nil, nil)), &reply); err != nil {
				t.Fatal(err)
			}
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

			stateLock, err := lockStateDir(state)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = stateLock.Close() })
			var log bytes.Buffer
			ret := run(t.Context(), []string{"--prepare-dnsbl-snapshot", "--state-dir", state,
				"--db-dir", filepath.Join(dir, "db"), "--resource-dir", resourceDir, "--settings-file", settingsFile}, &log)
			if err := stateLock.Close(); err != nil {
				t.Fatal(err)
			}
			if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, legacy) {
				t.Fatalf("preparation changed the old Core's snapshot: %v", err)
			}
			prepared := path + ".prepared"
			if change == "missing list" {
				if ret != 1 {
					t.Errorf("missing list: exit = %d, want 1: %s", ret, &log)
				}
				if _, err := os.Stat(prepared); !os.IsNotExist(err) {
					t.Errorf("preparation after missing list: %v, want absence", err)
				}
				return
			}
			if ret != 0 {
				t.Fatalf("preparation while old Core holds core.lock: exit %d: %s", ret, &log)
			}
			if err := decider.CheckSnapshot(prepared); err != nil {
				t.Fatal(err)
			}
			staged, err := os.Open(prepared)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = staged.Close() })
			identity, err := staged.Stat()
			if err != nil {
				t.Fatal(err)
			}
			want := preparedName
			var dns map[string]any
			switch change {
			case "manifest":
				want = "newer.example"
				if _, err := dnsbl.Publish(store, blockingSet(want)); err != nil {
					t.Fatal(err)
				}
			case "settings":
				dns = map[string]any{"metricsClientIp": true}
			case "damaged preparation":
				if err := os.Truncate(prepared, 20); err != nil {
					t.Fatal(err)
				}
			}
			h := startDNSCore(t, dir, dns, "--resource-dir", resourceDir)
			active, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if os.SameFile(identity, active) != (change == "none") {
				t.Errorf("startup activated the prepared file = %t with change %q", os.SameFile(identity, active), change)
			}
			if !h.blocked(want) || h.blocked("old.example") || (want != preparedName && h.blocked(preparedName)) {
				t.Errorf("startup did not serve only the expected list with %q blocked", want)
			}
		})
	}
}

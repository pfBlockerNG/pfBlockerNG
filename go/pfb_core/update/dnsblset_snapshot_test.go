package update

import (
	"bytes"
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
)

// snapshotSettings is dnsblSettings with Core's full dns and policy/dnsbl values, what the snapshot build reads.
func snapshotSettings(groups []any) map[string]map[string]any {
	dns, policy := coretest.Settings()
	settings := dnsblSettings(groups, dnsblPolicy(policy))
	maps.Copy(dns, settings["dns"])
	settings["dns"] = dns
	return settings
}

// Issue #4303, slice B-b: the DNSBL build writes the decider's snapshot, built from the set it published, to the snapshot
// file; a snapshot build that fails leaves the file as it was and is reported; while DNSBL is off nothing is written.
//
// GIVEN a DNSBL group with a feed
// WHEN the build runs, THEN the snapshot file holds a snapshot;
// WHEN the feed changes and the snapshot build fails, THEN the file keeps its bytes and the build reports an issue;
// WHEN the build runs again, THEN the file holds the new snapshot;
// WHEN DNSBL is off, THEN the build writes no file.
func TestTheDNSBLBuildWritesTheSnapshotFile(t *testing.T) {
	t.Parallel()
	s := dnsblTree(t)
	s.Snapshot = filepath.Join(t.TempDir(), "state", "dnsbl.snapshot")
	if err := os.MkdirAll(filepath.Dir(s.Snapshot), 0o700); err != nil {
		t.Fatal(err)
	}
	staged(t, s, "Ads", "ads.example")
	settings := snapshotSettings([]any{dnsblGroup("G", "unbound", "", dnsblFeed("Ads", "enabled", "deny"))})
	if _, err := s.Build(context.Background(), DNSBLInput{Settings: settings}); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(s.Snapshot)
	if err != nil {
		t.Fatalf("no snapshot file after a DNSBL build: %v", err)
	}
	if !bytes.HasPrefix(first, []byte("pfbDNSBL")) || len(first) < 64 {
		t.Fatalf("the snapshot file is not a snapshot: %q", first[:min(len(first), 32)])
	}

	staged(t, s, "Ads", "ads.example", "more.example")
	broken := snapshotSettings([]any{dnsblGroup("G", "unbound", "", dnsblFeed("Ads", "enabled", "deny"))})
	delete(broken["dns"], "decisionCacheMax") // the settings the snapshot build reads do not read whole
	out, err := s.Build(context.Background(), DNSBLInput{Settings: broken})
	if err != nil {
		t.Fatalf("a failed snapshot build failed the DNSBL build: %v", err)
	}
	if kept, _ := os.ReadFile(s.Snapshot); !bytes.Equal(kept, first) {
		t.Error("a failed snapshot build changed the snapshot file")
	}
	if !slices.ContainsFunc(out.Issues, func(i apply.Issue) bool { return i.Code == "dnsbl_snapshot_failed" }) {
		t.Errorf("issues = %+v: want the failed snapshot build reported", out.Issues)
	}
	if entries, _ := os.ReadDir(filepath.Dir(s.Snapshot)); len(entries) != 1 {
		t.Errorf("the state folder holds %d files, want the snapshot alone", len(entries))
	}

	if _, err := s.Build(context.Background(), DNSBLInput{Settings: settings}); err != nil {
		t.Fatal(err)
	}
	if second, _ := os.ReadFile(s.Snapshot); bytes.Equal(second, first) {
		t.Error("the snapshot file was not rewritten after the feed changed")
	}

	if entries, _ := os.ReadDir(filepath.Dir(s.Snapshot)); len(entries) != 2 {
		t.Errorf("the state folder holds %d files, want the snapshot and the one before it (#4986)", len(entries))
	}

	if err := os.WriteFile(s.Snapshot+".loading", []byte("1 1 1"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings["policy/dnsbl"]["enabled"] = false
	if _, err := s.Build(context.Background(), DNSBLInput{Settings: settings}); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(filepath.Dir(s.Snapshot)); len(entries) != 0 {
		t.Errorf("DNSBL is off, yet the state folder holds %v: turned on again, it would serve the old lists", entries)
	}
}

// Issue #4806: an Update whose only change is the TLD Allow selection publishes the same DNSBL set, yet writes a new snapshot, which
// is how the saved selection takes effect.
func TestAnUpdateThatChangesOnlyTheTLDAllowSelectionWritesANewSnapshot(t *testing.T) {
	t.Parallel()
	s := dnsblTree(t)
	s.Snapshot = filepath.Join(t.TempDir(), "dnsbl.snapshot")
	staged(t, s, "Ads", "ads.example")
	build := func(tld string) (DNSBLOut, []byte) {
		t.Helper()
		settings := snapshotSettings([]any{dnsblGroup("G", "unbound", "", dnsblFeed("Ads", "enabled", "deny"))})
		settings["policy/dnsbl"]["tldAllow"] = true
		settings["policy/dnsbl"]["tldAllowGtld"] = []any{map[string]any{"tld": tld}}
		out, err := s.Build(context.Background(), DNSBLInput{Settings: settings})
		if err != nil || len(out.Issues) != 0 {
			t.Fatalf("Build = %+v, %v", out.Issues, err)
		}
		b, err := os.ReadFile(s.Snapshot)
		if err != nil {
			t.Fatal(err)
		}
		return out, b
	}
	_, com := build("com")
	out, org := build("org")
	if out.Changed {
		t.Error("before-state: the selection alone changed the published set")
	}
	if bytes.Equal(com, org) {
		t.Error("the snapshot written for another TLD Allow selection is the one before")
	}
}

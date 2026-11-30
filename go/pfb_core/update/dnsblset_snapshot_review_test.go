package update

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
)

// snapshotTree is dnsblTree with a snapshot file in its own state folder.
func snapshotTree(t *testing.T) DNSBLSet {
	t.Helper()
	s := dnsblTree(t)
	s.Snapshot = filepath.Join(t.TempDir(), "dnsbl.snapshot")
	return s
}

// Turning DNSBL off removes the snapshot file: nothing must serve a DNSBL that is off.
func TestTurningDNSBLOffRemovesTheSnapshotFile(t *testing.T) {
	t.Parallel()
	s := snapshotTree(t)
	staged(t, s, "Ads", "ads.example")
	settings := snapshotSettings([]any{dnsblGroup("G", "unbound", "", dnsblFeed("Ads", "enabled", "deny"))})
	if _, err := s.Build(context.Background(), DNSBLInput{Settings: settings}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.Snapshot); err != nil {
		t.Fatalf("no snapshot file after a DNSBL build: %v", err)
	}
	settings["policy/dnsbl"]["enabled"] = false
	if _, err := s.Build(context.Background(), DNSBLInput{Settings: settings}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.Snapshot); !os.IsNotExist(err) {
		t.Errorf("DNSBL is off, yet the snapshot file stays: %v", err)
	}
}

// The snapshot builds from the values Core's settings store holds (integers are int64 there), not only from JSON.
func TestTheSnapshotBuildsFromCoresSettingsStore(t *testing.T) {
	t.Parallel()
	st, err := settings.Open(t.TempDir(), settings.Production())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Initialize(t.Context(), map[string]map[string]json.RawMessage{}); err != nil {
		t.Fatal(err)
	}
	dns, err := st.GetClear("dns")
	if err != nil {
		t.Fatal(err)
	}
	policy, err := st.GetClear("policy/dnsbl")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := dns["decisionCacheMax"].(int64); !ok {
		t.Fatalf("dns.decisionCacheMax is %T, want the store's int64", dns["decisionCacheMax"])
	}
	s := snapshotTree(t)
	staged(t, s, "Ads", "ads.example")
	in := dnsblSettings([]any{dnsblGroup("G", "unbound", "", dnsblFeed("Ads", "enabled", "deny"))}, dnsblPolicy(nil))
	maps.Copy(policy, in["policy/dnsbl"])
	dns["pfbDnsEnabled"] = true
	in["dns"], in["policy/dnsbl"] = dns, policy
	out, err := s.Build(context.Background(), DNSBLInput{Settings: in})
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(out.Issues, func(i apply.Issue) bool { return i.Code == "dnsbl_snapshot_failed" }) {
		t.Errorf("issues = %+v: the store's settings do not build a snapshot", out.Issues)
	}
	if _, err := os.Stat(s.Snapshot); err != nil {
		t.Errorf("no snapshot file: %v", err)
	}
}

// After a feed gains a row, the rewritten file holds it.
func TestTheRewrittenSnapshotHoldsTheNewRow(t *testing.T) {
	t.Parallel()
	s := snapshotTree(t)
	staged(t, s, "Ads", "ads.example")
	settings := snapshotSettings([]any{dnsblGroup("G", "unbound", "", dnsblFeed("Ads", "enabled", "deny"))})
	if _, err := s.Build(context.Background(), DNSBLInput{Settings: settings}); err != nil {
		t.Fatal(err)
	}
	staged(t, s, "Ads", "ads.example", "more.example")
	if _, err := s.Build(context.Background(), DNSBLInput{Settings: settings}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(s.Snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte("more.example")) {
		t.Error("the rewritten snapshot does not hold the feed's new row")
	}
}

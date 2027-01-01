package update

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/dnswire"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/paritycorpus"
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

func wantSnapshotBlocks(t *testing.T, path string, settings map[string]map[string]any, blocked, unlisted []string) {
	t.Helper()
	f, err := decider.Open(decider.Options{Snapshot: path, StatsDir: t.TempDir(), DNS: settings["dns"], Policy: settings["policy/dnsbl"]})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if got := f.DNSBL(); got == nil || !got.SnapshotServed {
		t.Fatalf("DNSBL status = %+v, want the snapshot served", got)
	}
	for i, name := range append(slices.Clip(blocked), unlisted...) {
		wire, err := paritycorpus.BuildQuery(name+".", dnswire.TYPE_A)
		if err != nil {
			t.Fatal(err)
		}
		trace := f.Trace(wire, "192.0.2.7", func([]byte) []byte { return nil }, nil)
		want := ""
		if i < len(blocked) {
			want = "block"
		}
		if got := trace.Decided.Action; got != want {
			t.Errorf("%s decision = %q, want %q", name, got, want)
		}
	}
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
	wantSnapshotBlocks(t, s.Snapshot, settings, []string{"ads.example"}, []string{"more.example"})
	staged(t, s, "Ads", "ads.example", "more.example")
	if _, err := s.Build(context.Background(), DNSBLInput{Settings: settings}); err != nil {
		t.Fatal(err)
	}
	wantSnapshotBlocks(t, s.Snapshot, settings, []string{"more.example"}, nil)
}

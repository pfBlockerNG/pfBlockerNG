package update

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
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

func TestSnapshotUpgradeNeedsTheGroupPolicyTOP1MList(t *testing.T) {
	s := dnsblTree(t)
	stateDir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	s.Snapshot = filepath.Join(stateDir, "dnsbl.snapshot")
	in := clientSettings(t, kidsPolicy)
	var saved settings.Snapshot
	for projection, value := range in {
		saved.Projections = append(saved.Projections, settings.ProjectionValue{ResourceID: "settings/" + projection, Value: value})
	}
	localTOP1M := filepath.Join(s.ListDir, "top-1m.csv")
	const list = "1,first.com\n2,second.com\n"
	touch(t, localTOP1M, list)
	published, err := dnsbl.Publish(s.Store, publishedFeeds())
	if err != nil {
		t.Fatal(err)
	}
	base, policies, issues := s.policyLayers(in, published.Set)
	if len(issues) != 0 || len(policies.Layers) != 1 || len(policies.Layers[0].Set.Top1m) != 2 {
		t.Fatalf("before upgrade, policy layers = %+v, issues = %+v, want a policy with two TOP1M domains", policies.Layers, issues)
	}
	if _, err := decider.WriteSnapshot(s.Snapshot, base, in["dns"], in["policy/dnsbl"], policies); err != nil {
		t.Fatal(err)
	}
	legacy, err := os.ReadFile(s.Snapshot)
	if err != nil {
		t.Fatal(err)
	}
	// Startup probes the legacy header and rebuilds without decoding it.
	binary.BigEndian.PutUint32(legacy[len("pfbDNSBL"):], 1)
	body := legacy[:len(legacy)-16]
	digest := xxh3.Hash128(body).Bytes()
	legacy = append(body, digest[:]...)
	if err := os.WriteFile(s.Snapshot, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(localTOP1M); err != nil {
		t.Fatal(err)
	}

	rebuild := func() error {
		return RebuildDNSBLSnapshot(t.Context(), stateDir, s.ListDir, s.SafeSearchDir, s.Snapshot, s.Store, saved)
	}
	if err := rebuild(); err == nil || !strings.Contains(err.Error(), `Group Policy "Kids" has no TOP1M list`) {
		t.Errorf("rebuild with missing TOP1M = %v, want an error naming the Group Policy and list", err)
	}
	if after, err := os.ReadFile(s.Snapshot); err != nil || !bytes.Equal(after, legacy) {
		t.Errorf("legacy snapshot after failed rebuild: %d bytes, error %v, want the original %d bytes", len(after), err, len(legacy))
	}

	touch(t, localTOP1M, list)
	if err := rebuild(); err != nil {
		t.Fatalf("rebuild with TOP1M restored: %v", err)
	}
	if err := decider.CheckSnapshot(s.Snapshot); err != nil {
		t.Errorf("snapshot after rebuild: %v, want the current format", err)
	}
}

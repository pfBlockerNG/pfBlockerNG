// issue #4806: a snapshot that does not load is no build, so no Update has applied the TLD Allow the settings hold: it blocks
// nothing until an Update builds one, whatever stops the load.
package decider

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

func TestASavedTLDAllowBlocksNothingWhileNoSnapshotLoaded(t *testing.T) {
	for _, c := range []struct {
		name string
		open func(t *testing.T, path string) *Frontend
	}{
		{"a damaged snapshot file", func(t *testing.T, path string) *Frontend {
			if err := os.WriteFile(path, []byte("garbage"), 0o600); err != nil {
				t.Fatal(err)
			}
			dns, policy := coretest.Settings()
			return openOn(t, path, dns, policy)
		}},
		{"settings that do not read when Core starts", func(t *testing.T, path string) *Frontend {
			writeBlocking(t, path, "ads.example")
			dns, policy := coretest.Settings()
			delete(dns, "decisionCacheMax")
			return openOn(t, path, dns, policy)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := c.open(t, filepath.Join(t.TempDir(), "dnsbl.snapshot"))
			dns, policy := tldAllowSaved(nil, "com")
			if err := f.SetSettings(dns, policy); err != nil {
				t.Fatalf("SetSettings: %v", err)
			}
			if !forwards(t, f, "example.org") {
				t.Errorf("after the save: example.org answers %v, want it forwarded", answers(t, f, "example.org"))
			}
		})
	}
}

// An Update whose snapshot does not load keeps the generation served, and with it the TLD Allow that generation was built with.
func TestAFailedLoadKeepsTheTLDAllowTheServedSnapshotWasBuiltWith(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	dns, policy := tldAllowSaved(nil, "com")
	if _, err := WriteSnapshot(path, dnsbl.Set{BuiltinLogFlag: "1", PSL: []byte(tldAllowPSL)}, dns, policy); err != nil {
		t.Fatalf("WriteSnapshot: %v", err)
	}
	f := openOn(t, path, dns, policy)
	if err := os.WriteFile(path, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	dns, policy = coretest.Settings()
	if err := f.SetSettings(dns, policy); err != nil {
		t.Fatalf("SetSettings: %v", err)
	}
	if err := f.Reload(nil); err == nil {
		t.Fatal("Reload of a damaged snapshot returned no error")
	}
	if !blockedBy(t, f, "example.org") {
		t.Errorf("after the failed load: example.org answers %v, want it blocked as built", answers(t, f, "example.org"))
	}
}

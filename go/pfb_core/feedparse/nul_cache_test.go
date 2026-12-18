package feedparse

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/digest"
)

// Scenario: a .norm cached beside a sidecar that names the same download is reused, whether or not the download holds a NUL.
// A list cached before the NUL line rule keeps its NUL-stripped line until its download changes: no migration, and no
// rebuild and log line on every Update for a list that holds a NUL for good.
func TestACachedNormOfAnUnchangedDownloadHoldingANulIsReused(t *testing.T) {
	const orig = "a.example\nb\x00.example\nc.example\n"
	dir := t.TempDir()
	norm := filepath.Join(dir, "feed.norm")
	for path, body := range map[string]string{filepath.Join(dir, "feed.orig"): orig, norm: "CACHED-NORM-NOT-REBUILT\n",
		norm + ".src." + digest.XXH128: digest.Bytes([]byte(orig))} {
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res := NormalizeFile(dir, "feed")
	if !res.Normalized || res.Changed || res.DroppedNUL != 0 || res.Path != norm {
		t.Errorf("NormalizeFile = %+v, want the cached .norm, unchanged", res)
	}
	if got, err := os.ReadFile(norm); err != nil || string(got) != "CACHED-NORM-NOT-REBUILT\n" {
		t.Errorf("the .norm = %q (%v), want it left alone", got, err)
	}
}

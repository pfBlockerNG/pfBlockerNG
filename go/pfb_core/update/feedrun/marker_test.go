package feedrun

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
)

// Scenario: a feed that once failed its download downloads again.
// Given a published feed with its failure marker, when a run transfers the source , then the marker is removed with the run's publication, as the former
// PHP feed block unlinked "{header}.fail" on a successful download. A run that transfers nothing (a Reload) or
// whose transfer fails leaves the marker as it stands.
func TestASuccessfulTransferRemovesTheFailMarker(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, stage *Stage, feed *feedset.List, source string)
		force string
		want  bool // the marker stands after the run
	}{
		{"a changed download", func(t *testing.T, _ *Stage, _ *feedset.List, source string) {
			writeFile(t, source, "198.51.100.2\n")
		}, "none", false},
		{"a forced download", func(t *testing.T, _ *Stage, _ *feedset.List, source string) {
			writeFile(t, source, "198.51.100.1\n")
		}, "download", false},
		{"a Reload", func(*testing.T, *Stage, *feedset.List, string) {}, "parse", true},
		{"a failed transfer", func(*testing.T, *Stage, *feedset.List, string) {}, "none", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stage, feed, source := localStage(t)
			writeFile(t, source, "198.51.100.1\n")
			if r := runs(stage, feed, "none"); r.Outcome != "changed" {
				t.Fatalf("the baseline run = %+v", r)
			}
			if err := os.Remove(source); err != nil {
				t.Fatal(err)
			}
			marker := filepath.Join(stage.Dirs["ipv4"], "feed_v4.fail")
			writeFile(t, marker, "")
			tc.setup(t, stage, &feed, source)
			r := runs(stage, feed, tc.force)
			if (r.Outcome == "failed") != (tc.name == "a failed transfer") {
				t.Fatalf("the run = %+v", r)
			}
			if got := regularExists(marker); got != tc.want {
				t.Errorf("after the run the marker stands: %v, want %v", got, tc.want)
			}
		})
	}
}

// The DNSBL snapshot file's second review (issue #4303, slice B-b): a write that panics leaves no temp file, an unknown RAM size is said as such, and the RAM gate counts a shared feed body once.
package decider

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
)

// A write that panics removes its temp file.
func TestAWriteThatPanicsLeavesNoTempFile(t *testing.T) {
	s := newSnapshot()
	s.regexDB.set("broken", &regexEntry{}) // no compiled program: the encoder panics on it
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	func() {
		defer func() { recover() }()
		writeSnapshotFile(path, s)
	}()
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Errorf("a write that panicked left its temp file: %v", err)
	}
}

// A RAM size the platform cannot give is said as such, not as a box too small; the build is still declined.
func TestAnUnknownRAMSizeIsSaidAsSuch(t *testing.T) {
	saved := snapshotTotalRAM
	t.Cleanup(func() { snapshotTotalRAM = saved })
	snapshotTotalRAM = func() (uint64, bool) { return 0, false }
	dns, policy := coretest.Settings()
	_, err := WriteSnapshot(filepath.Join(t.TempDir(), "dnsbl.snapshot"), smallSet(), dns, policy)
	if err == nil || strings.Contains(err.Error(), "RAM-constrained") || !strings.Contains(err.Error(), "unknown") {
		t.Errorf("WriteSnapshot = %v, want a refusal that says the RAM size is unknown", err)
	}
}

// Two feeds of one name share one body: the gate counts its rows once as entries, with every other row and TOP1M name,
// and its regex row once per feed, as the build compiles it (a byte less declines).
func TestTheRAMGateCountsASharedFeedBodyOnce(t *testing.T) {
	set := smallSet()
	set.Feeds = append(set.Feeds, set.Feeds[0]) // the same name and rows again
	rows := smallSetRows
	program := regexrules.RetainedBytes(`^track[0-9]+\.example$`, false) // the shared body's one regex row
	retained := uint64(rows)*RELOAD_BYTES_PER_ENTRY + 2*program + regexrules.RetainedBytes(`^beacon\.`, false)
	saved := snapshotTotalRAM
	t.Cleanup(func() { snapshotTotalRAM = saved })
	fits := 2*retained + RELOAD_RAM_HEADROOM_BYTES
	snapshotTotalRAM = func() (uint64, bool) { return fits, true }
	dns, policy := coretest.Settings()
	if _, err := WriteSnapshot(filepath.Join(t.TempDir(), "dnsbl.snapshot"), set, dns, policy); err != nil {
		t.Errorf("WriteSnapshot = %v, want the shared body's entries counted once", err)
	}
	snapshotTotalRAM = func() (uint64, bool) { return fits - 1, true }
	if _, err := WriteSnapshot(filepath.Join(t.TempDir(), "dnsbl.snapshot"), set, dns, policy); err == nil {
		t.Errorf("WriteSnapshot on %d bytes = nil, want the RAM gate's refusal one byte under the projection", fits-1)
	}
}

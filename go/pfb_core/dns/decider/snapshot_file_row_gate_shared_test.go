package decider

import (
	"path/filepath"
	"strings"
	"testing"
)

// Two feeds of one name share one body: the row count before the settings counts its rows once, as the build holds them.
// A box that holds the rows counted once gets past it to the settings (here none, the error).
func TestTheRowCountCountsASharedFeedBodyOnce(t *testing.T) {
	set := smallSet()
	set.Feeds = append(set.Feeds, set.Feeds[0]) // the same name and rows again
	rows := uint64(len(set.Top1m) + len(set.Feeds[0].Rows) + len(set.Feeds[1].Rows))
	saved := snapshotTotalRAM
	t.Cleanup(func() { snapshotTotalRAM = saved })
	snapshotTotalRAM = func() (uint64, bool) { return 2*rows*RELOAD_BYTES_PER_ENTRY + RELOAD_RAM_HEADROOM_BYTES, true }
	_, err := WriteSnapshot(filepath.Join(t.TempDir(), "dnsbl.snapshot"), set, nil, nil)
	if err == nil || strings.Contains(err.Error(), "RAM-constrained") {
		t.Errorf("WriteSnapshot = %v; want the %d rows counted once, the settings' absence the error", err, rows)
	}
}

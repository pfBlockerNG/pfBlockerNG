// The snapshot write refuses a set whose rows alone do not fit the box before it reads the settings; the gate that
// charges the compiled programs follows it.
package decider

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// A set whose rows (the TOP1M names, then each feed's rows once per name) are one byte more than the box holds is refused for RAM,
// with no settings at all: they are not read. On a box that holds the rows, the write goes on to the settings, and their absence
// is the error.
func TestTheRowCountIsJudgedBeforeTheSettingsAreRead(t *testing.T) {
	set := smallSet()
	rows := uint64(smallSetRows)
	fits := 2*rows*RELOAD_BYTES_PER_ENTRY + RELOAD_RAM_HEADROOM_BYTES
	saved := snapshotTotalRAM
	t.Cleanup(func() { snapshotTotalRAM = saved })
	cases := []struct {
		name    string
		total   uint64
		ramFail bool
	}{
		{"a byte short of the rows", fits - 1, true},
		{"the rows fit", fits, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			snapshotTotalRAM = func() (uint64, bool) { return c.total, true }
			_, err := WriteSnapshot(filepath.Join(t.TempDir(), "dnsbl.snapshot"), set, nil, nil)
			if err == nil {
				t.Fatal("WriteSnapshot with no settings = nil, want an error")
			}
			ram := strings.Contains(err.Error(), "RAM-constrained")
			if ram != c.ramFail {
				t.Errorf("WriteSnapshot on %d bytes = %v; RAM refusal %v, want %v", c.total, err, ram, c.ramFail)
			}
			if c.ramFail && !strings.Contains(err.Error(), fmt.Sprint(rows, " entries")) {
				t.Errorf("WriteSnapshot = %v, want the refusal to count the %d rows", err, rows)
			}
		})
	}
}

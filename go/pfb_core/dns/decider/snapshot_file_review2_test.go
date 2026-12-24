// The DNSBL snapshot file's second review (issue #4303, slice B-b): a header's counts do not size an allocation, a write that
// panics leaves no temp file, an unknown RAM size is said as such, and the RAM gate counts a shared feed body once.
package decider

import (
	"bytes"
	"encoding/binary"
	"encoding/gob"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
)

// A damaged header whose counts the file's length allows is refused without allocating what they ask for.
func TestHeaderCountsDoNotSizeAnAllocation(t *testing.T) {
	const n = 40 << 20
	var b bytes.Buffer
	b.WriteString(snapshotMagic)
	binary.Write(&b, binary.BigEndian, uint32(snapshotVersion))
	if err := gob.NewEncoder(&b).Encode(snapshotHeader{Blocks: n, Data: n, Zone: n, White: n, SafeSearch: n, HasSafeSearch: true}); err != nil {
		t.Fatal(err)
	}
	b.Write(make([]byte, n+16)) // the length the counts need, and no table
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	b.Reset()
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	s, err := loadSnapshotFile(path)
	runtime.ReadMemStats(&after)
	if err == nil || s != nil {
		t.Fatalf("loadSnapshotFile = %v, %v; want a refusal", s, err)
	}
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 32<<20 {
		t.Errorf("refusing the damaged header allocated %d MiB", grew>>20)
	}
}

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
	rows := len(set.Top1m) + len(set.Feeds[0].Rows) + len(set.Feeds[1].Rows)
	program := regexrules.RetainedBytes(`^track[0-9]+\.example$`, false) // the shared body's one regex row
	retained := uint64(rows)*RELOAD_BYTES_PER_ENTRY + 2*program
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

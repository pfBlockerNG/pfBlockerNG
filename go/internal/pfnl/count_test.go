package pfnl

import (
	"net/netip"
	"syscall"
	"testing"
)

// Scenario (#5138): the pf of pfSense 2.9 answers a table test with the number of addresses that match alone; FreeBSD's f05af59fba69
// added the entries. As the reader asks for one address, the number says whether the table holds it.
func TestInTableOfAKernelThatOnlyCounts(t *testing.T) {
	for count, want := range map[uint32]bool{0: false, 1: true} {
		k := &kernel{answer: func(byte, attrs) ([][]byte, syscall.Errno) { return [][]byte{u32(4, count)}, 0 }}
		entry, held, err := dial(t, k).InTable("snort2c", netip.MustParseAddr("192.0.2.7"))
		if err != nil || held != want || entry.IsValid() {
			t.Errorf("%d addresses match: got %v, %v, %v, want no entry, %v", count, entry, held, err, want)
		}
	}
}

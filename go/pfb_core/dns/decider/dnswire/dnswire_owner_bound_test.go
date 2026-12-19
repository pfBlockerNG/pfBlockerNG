package dnswire

import (
	"encoding/binary"
	"runtime"
	"testing"
)

// queryWithOwnerOfLabels is a one-question query whose one additional record's owner is n one-octet labels, terminated.
func queryWithOwnerOfLabels(n int) []byte {
	msg := []byte{0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1}
	msg = append(msg, 1, 'a', 0, 0, 1, 0, 1)
	for range n {
		msg = append(msg, 1, 'a')
	}
	msg = append(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, TYPE_OPT)
	msg = binary.BigEndian.AppendUint16(msg, 4096)
	return append(msg, 0, 0, 0, 0, 0, 0)
}

// bytesPerParse is the heap a Parse of msg allocates, averaged over a few runs.
func bytesPerParse(msg []byte) uint64 {
	const runs = 10
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for range runs {
		_, _ = Parse(msg)
	}
	runtime.ReadMemStats(&after)
	return (after.TotalAlloc - before.TotalAlloc) / runs
}

// An owner longer than 255 octets is refused, with the decoder's own error, at the label that crosses the limit: a
// packet-sized owner costs what a just-too-long one does, not memory in proportion to its label count.
func TestParseRefusesAnOverLongOwnerAtTheLimit(t *testing.T) {
	justOver := queryWithOwnerOfLabels(128) // 1 + 128*2 = 257 octets
	packetSized := queryWithOwnerOfLabels(32000)
	for _, msg := range [][]byte{justOver, packetSized} {
		if _, err := Parse(msg); err == nil || err.Error() != "name longer than 255 octets" {
			t.Fatalf("Parse(%d-octet query) error = %v; want name longer than 255 octets", len(msg), err)
		}
	}
	small, large := bytesPerParse(justOver), bytesPerParse(packetSized)
	if large > 2*small {
		t.Errorf("Parse allocated %d bytes for a %d-octet owner query, %d for a %d-octet one; want at most 2x",
			large, len(packetSized), small, len(justOver))
	}
}

package decider

import (
	"bytes"
	"encoding/binary"
	"encoding/gob"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zeebo/xxh3"
)

// craftedSnapshot is a file of the current format holding hdr, with a valid footer, metadata digest, and full-file digest.
func craftedSnapshot(t *testing.T, hdr snapshotHeader) string {
	t.Helper()
	var b bytes.Buffer
	b.WriteString(snapshotMagic)
	binary.Write(&b, binary.BigEndian, uint32(snapshotVersion))
	metaOffset := uint64(b.Len())
	if err := gob.NewEncoder(&b).Encode(hdr); err != nil {
		t.Fatal(err)
	}
	metaLength := uint64(b.Len()) - metaOffset
	binary.Write(&b, binary.BigEndian, [2]uint64{metaOffset, metaLength})
	metaSum := xxh3.Hash128(b.Bytes()[metaOffset:]).Bytes()
	b.Write(metaSum[:])
	sum := xxh3.Hash128(b.Bytes()).Bytes()
	b.Write(sum[:])
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// A payload may name only one before it, so a crafted file cannot loop or nest without bound: a payload naming itself or one
// after it, or a map longer than the file, is refused.
func TestASnapshotPayloadMayNameOnlyAnEarlierOne(t *testing.T) {
	for name, path := range map[string]string{
		"self apex":        craftedSnapshot(t, snapshotHeader{Blocks: []fileBlock{{Apex: 1}}}),
		"later fallback":   craftedSnapshot(t, snapshotHeader{Blocks: []fileBlock{{Fallback: 2}, {}}}),
		"before the first": craftedSnapshot(t, snapshotHeader{Blocks: []fileBlock{{Apex: -1}}}),
		"map past file":    craftedSnapshot(t, snapshotHeader{Maps: [5]fileMap{{Offset: snapshotHead, Length: 1 << 40}}}),
		"negative map":     craftedSnapshot(t, snapshotHeader{Maps: [5]fileMap{{Offset: snapshotHead, Length: -1}}}),
	} {
		if s, err := loadSnapshotFile(path); err == nil || s != nil {
			t.Errorf("%s: loadSnapshotFile = %v, %v; want a refusal", name, s, err)
		}
	}
}

// A long apex chain is written and loaded without recursion and keeps its length.
func TestALongApexChainRoundTrips(t *testing.T) {
	const depth = 200_000
	s := newSnapshot()
	var e *blockEntry
	for i := range depth {
		e = &blockEntry{log: "1", index: i, apex: e}
	}
	s.zoneDB["deep.example"] = e
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	if err := writeSnapshotFile(path, s); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadSnapshotFile(path)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for e := loaded.listed.zoneEntry("deep.example"); e != nil; e = e.apex {
		if e.index != depth-1-n {
			t.Fatalf("link %d has index %d", n, e.index)
		}
		n++
	}
	if n != depth {
		t.Errorf("the loaded chain has %d links, want %d", n, depth)
	}
	if _, err := loadSnapshotFile(path + ".absent"); err == nil || !strings.Contains(err.Error(), "absent") {
		t.Errorf("an absent file: %v", err)
	}
}

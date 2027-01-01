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

// craftedSnapshot is a file of the current format holding hdr and the given chunks, with a valid digest.
func craftedSnapshot(t *testing.T, hdr snapshotHeader, chunks ...any) string {
	t.Helper()
	var b bytes.Buffer
	b.WriteString(snapshotMagic)
	binary.Write(&b, binary.BigEndian, uint32(snapshotVersion))
	enc := gob.NewEncoder(&b)
	for _, v := range append([]any{hdr}, chunks...) {
		if err := enc.Encode(v); err != nil {
			t.Fatal(err)
		}
	}
	sum := xxh3.Hash128(b.Bytes()).Bytes()
	b.Write(sum[:])
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// A payload may name only one before it, so a crafted file cannot loop or nest without bound: a payload naming itself or one
// after it, or a key naming no payload, is refused.
func TestASnapshotPayloadMayNameOnlyAnEarlierOne(t *testing.T) {
	for name, path := range map[string]string{
		"self apex":       craftedSnapshot(t, snapshotHeader{Blocks: 1}, []fileBlock{{Apex: 1}}),
		"later fallback":  craftedSnapshot(t, snapshotHeader{Blocks: 2}, []fileBlock{{Fallback: 2}, {}}),
		"key past blocks": craftedSnapshot(t, snapshotHeader{Blocks: 1, Data: 1}, []fileBlock{{}}, []fileKeyed{{"a.example", 1}}),
		"count past file": craftedSnapshot(t, snapshotHeader{Blocks: 1 << 40}),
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

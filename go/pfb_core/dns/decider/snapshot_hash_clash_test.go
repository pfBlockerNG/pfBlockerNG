// Two listed names of one hash are noticed when the snapshot is loaded (issue #6776).
package decider

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/gob"
	"hash/maphash"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zeebo/xxh3"
)

// writeRaw writes a snapshot file that lists the exact names given, with a right digest.
func writeRaw(t *testing.T, names ...string) string {
	t.Helper()
	var b bytes.Buffer
	w := bufio.NewWriter(&b)
	w.WriteString(snapshotMagic)
	binary.Write(w, binary.BigEndian, uint32(snapshotVersion))
	enc := gob.NewEncoder(w)
	keys := make([]fileKeyed, len(names))
	for i, name := range names {
		keys[i].Key = name
	}
	for _, v := range []any{snapshotHeader{Blocks: 1, Data: len(names), BuiltinLogFlag: "1"}, []fileBlock{{Log: "1", Band: 1}}, keys} {
		if err := enc.Encode(v); err != nil {
			t.Fatal(err)
		}
	}
	w.Flush()
	sum := xxh3.Hash128(b.Bytes()).Bytes()
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	if err := os.WriteFile(path, append(b.Bytes(), sum[:]...), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Two names with one hash would be one entry, so the file is read again with another seed. A file that lists a name twice
// has the same hash twice with every seed: it is refused, after a few reads.
func TestNamesThatShareAHashAreReadAgainWithAnotherSeed(t *testing.T) {
	real := newHashSeed
	t.Cleanup(func() { newHashSeed = real })
	var seeds []maphash.Seed
	newHashSeed = func() maphash.Seed { seeds = append(seeds, real()); return seeds[len(seeds)-1] }

	if s, err := loadSnapshotFile(writeRaw(t, "a.example", "b.example")); err != nil || s.entries() != 2 || len(seeds) != 1 {
		t.Fatalf("two names: %v, %d seeds, want both loaded with one seed", err, len(seeds))
	}
	seeds = nil
	s, err := loadSnapshotFile(writeRaw(t, "a.example", "a.example"))
	if err == nil || s != nil || !strings.Contains(err.Error(), "share a hash") {
		t.Errorf("a file that lists a name twice: %v, want it refused for a shared hash", err)
	}
	if len(seeds) != hashAttempts || seeds[0] == seeds[1] {
		t.Errorf("%d seeds, want %d different ones", len(seeds), hashAttempts)
	}
}

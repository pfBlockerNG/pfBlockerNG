// Two listed names of one hash are noticed when the snapshot is loaded (issue #6776).
package decider

import (
	"fmt"
	"hash/maphash"
	"os"
	"strings"
	"testing"
)

// writeRaw writes a snapshot file, with a right digest, that lists the exact names of each part: Baseline's, then a policy's each.
func writeRaw(t *testing.T, parts ...[]string) string {
	t.Helper()
	var values []any
	for _, names := range parts {
		keys := make([]fileKeyed, len(names))
		for i, name := range names {
			keys[i].Key = name
		}
		values = append(values, snapshotHeader{Blocks: 1, Data: len(names), BuiltinLogFlag: "1"}, []fileBlock{{Log: "1", Band: PRIO_FEED_BLOCK}}, keys)
	}
	header := values[0].(snapshotHeader)
	for n := range parts[1:] {
		header.Layers = append(header.Layers, fileLayer{ID: fmt.Sprint("p.", n)})
	}
	return craftedSnapshot(t, header, values[1:]...)
}

// Two names with one hash would be one entry, so the file is read again with another seed. A file that lists a name twice
// has the same hash twice with every seed: it is refused, after a few reads.
func TestNamesThatShareAHashAreReadAgainWithAnotherSeed(t *testing.T) {
	real := newHashSeed
	t.Cleanup(func() { newHashSeed = real })
	var seeds []maphash.Seed
	onSeed := func() {}
	newHashSeed = func() maphash.Seed { onSeed(); seeds = append(seeds, real()); return seeds[len(seeds)-1] }

	good, twice := []string{"a.example", "b.example"}, []string{"a.example", "a.example"}
	if s, err := loadSnapshotFile(writeRaw(t, good)); err != nil || s.entries() != 2 || len(seeds) != 1 {
		t.Fatalf("two names: %v, %d seeds, want both loaded with one seed", err, len(seeds))
	}
	for part, path := range map[string]string{"Baseline": writeRaw(t, twice), "a Group Policy": writeRaw(t, good, twice)} {
		seeds = nil
		s, err := loadSnapshotFile(path)
		if err == nil || s != nil || !strings.Contains(err.Error(), "share a hash") {
			t.Errorf("%s lists a name twice: %v, want it refused for a shared hash", part, err)
		}
		if len(seeds) != hashAttempts || seeds[0] == seeds[1] {
			t.Errorf("%s lists a name twice: %d seeds, want %d different ones", part, len(seeds), hashAttempts)
		}
	}

	// A read that meets no shared hash is served: here the file is a good one by the second read.
	path := writeRaw(t, twice)
	seeds, onSeed = nil, func() {
		if len(seeds) == 0 { // the first read has the file open
			if err := os.Rename(writeRaw(t, good), path); err != nil {
				t.Fatal(err)
			}
		}
	}
	if s, err := loadSnapshotFile(path); err != nil || s == nil || s.entries() != 2 || len(seeds) != 2 {
		t.Errorf("the second read: %v, %d seeds, want it served", err, len(seeds))
	}
}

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

// sharesKey gives name the entry that table holds for listed, as if the two had the same 64-bit hash.
func sharesKey[V any](h *nameHashes, table map[uint64]V, name, listed string) {
	table[maphash.String(h.seed, name)] = table[maphash.String(h.seed, listed)]
}

// A name whose hash is that of a listed name has nothing of the listed name's rules, in the same table or in another one (issue #6819).
func TestANameWithTheHashOfAListedOneIsNotTakenForIt(t *testing.T) {
	for what, c := range map[string]struct {
		share    func(h *nameHashes)
		name, by string // by "": not blocked
		top1mOff bool
	}{
		"an unlisted name and an exact block": {name: "other.example",
			share: func(h *nameHashes) { sharesKey(h, h.data, "other.example", "exact.example") }},
		"an unlisted name and a wildcard": {name: "sub.other.example",
			share: func(h *nameHashes) { sharesKey(h, h.zone, "other.example", "wild.example") }},
		"an unlisted name and a name that TOP1M spares": {name: "other.example", top1mOff: true,
			share: func(h *nameHashes) { sharesKey(h, h.spared, "other.example", "spared.example") }},
		"a blocked name and an allowed one": {name: "exact.example", by: "exact.example",
			share: func(h *nameHashes) { sharesKey(h, h.white, "exact.example", "allowed.wild.example") }},
		"a blocked name and a TOP1M one": {name: "host.example", by: "host.example",
			share: func(h *nameHashes) { sharesKey(h, h.top1m, "host.example", "popular.example") }},
		"a blocked name without its www. and a TOP1M one": {name: "www.sub.host.example", by: "host.example",
			share: func(h *nameHashes) { sharesKey(h, h.top1m, "sub.host.example", "popular.example") }},
	} {
		s := loadedFrom(t, hashedSet())
		s.settings = &pfbSettings{}
		c.share(s.hashes)
		cfg := (&pfbUnbound{}).evaluateCfg(s)
		cfg.top1mOff = c.top1mOff
		if d := evaluateDomain(c.name, c.name, "example", false, cfg, s.containers()); d.isFound != (c.by != "") || d.bEval != c.by || d.inWhitelist {
			t.Errorf("%s: %s is blocked %t by %q, allowed %t; want it blocked by %q", what, c.name, d.isFound, d.bEval, d.inWhitelist, c.by)
		}
	}
}

// Two TOP1M names of one hash would be one entry with the check of one of them, so they are refused as in the other tables.
func TestTOP1MNamesThatShareAHashAreRefused(t *testing.T) {
	file := func(names ...string) string {
		return craftedSnapshot(t, snapshotHeader{Top1m: len(names), BuiltinLogFlag: "1"}, names)
	}
	if s, err := loadSnapshotFile(file("a.example", "b.example")); err != nil || !s.hashes.top1mLists("a.example") || !s.hashes.top1mLists("b.example") {
		t.Errorf("two TOP1M names: %v, want both loaded", err)
	}
	if _, err := loadSnapshotFile(file("a.example", "a.example")); err == nil || !strings.Contains(err.Error(), "share a hash") {
		t.Errorf("a TOP1M name listed twice: %v, want it refused for a shared hash", err)
	}
}

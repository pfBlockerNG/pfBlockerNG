// The tables of a loaded snapshot's listed names (issue #6819).
package decider

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"maps"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/zeebo/xxh3"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
)

// tableOf is want as a nameTable, filled as the loader fills one.
func tableOf(t *testing.T, want map[string]uint32) *nameTable {
	t.Helper()
	table := newNameTable(len(want))
	for read := range 2 {
		for _, name := range slices.Sorted(maps.Keys(want)) {
			if err := table.add(name, int(want[name])); err != nil {
				t.Fatalf("read %d, %q: %v", read+1, name, err)
			}
		}
		if read == 0 {
			table.place()
		}
	}
	return &table
}

// A table answers as a map of the same names does: for its names, for names one byte from them, and for others. Names are of any bytes
// and of each length that an entry can have.
func TestANameTableAnswersAsAMapDoes(t *testing.T) {
	seed := rand.Uint64()
	r := rand.New(rand.NewPCG(seed, 0))
	text := func(length int) string {
		b := make([]byte, length)
		for i := range b {
			b[i] = byte(r.IntN(256))
			if length%2 == 0 {
				b[i] = "ab.-"[b[i]%4] // few letters, so that many names differ little
			}
		}
		return string(b)
	}
	for _, size := range []int{0, 1, 2, 3, 4, 5, 100, 20_000} {
		want := map[string]uint32{}
		for len(want) < size {
			want[text(1+r.IntN(12))] = r.Uint32()
			want[text(1+r.IntN(math.MaxUint8))] = math.MaxUint32
		}
		table := tableOf(t, want)
		if table.names != len(want) {
			t.Errorf("seed %d, size %d: %d names, want %d", seed, size, table.names, len(want))
		}
		ask := func(name string) {
			number, held := want[name]
			if got, ok := table.find(name); ok != held || got != int(number) {
				t.Fatalf("seed %d, size %d: %q is %d, %t; want %d, %t", seed, size, name, got, ok, number, held)
			}
		}
		for name := range want {
			ask(name)
			ask(name[1:])
			ask(name[:len(name)-1])
			ask(name + "a")
			other := []byte(name)
			other[r.IntN(len(other))]++
			ask(string(other))
		}
		for range 1000 {
			ask(text(r.IntN(300)))
		}
	}
}

// What a table cannot hold is an error, and nothing is written outside a group's own place.
func TestANameTableRefusesWhatItCannotHold(t *testing.T) {
	for what, names := range map[string][]string{"a name twice": {"a", "a"}, "names out of order": {"b", "a"}, "an empty name": {""},
		"a name of 256 bytes": {strings.Repeat("a", 256)}} {
		table, err := newNameTable(len(names)), error(nil)
		for _, name := range names {
			err = table.add(name, 0)
		}
		if err == nil {
			t.Errorf("%s: accepted", what)
		}
	}
	full := newNameTable(1)
	full.starts[len(full.starts)-1] = math.MaxUint32 - 5 // an entry of one letter takes 6
	if err := full.add("a", 0); err == nil || !strings.Contains(err.Error(), "4 GiB") {
		t.Errorf("a table over 4 GiB: %v", err)
	}
	changed := newNameTable(1)
	changed.add("a", 0)
	changed.place()
	if err := changed.add("ab", 0); err == nil {
		t.Error("a name that was not counted: accepted")
	}
}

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

// A file that lists a name twice in one table, of Baseline or of a Group Policy, is refused. One name in two tables is not that.
func TestASnapshotThatListsANameTwiceIsRefused(t *testing.T) {
	good, twice := []string{"a.example", "b.example"}, []string{"a.example", "a.example"}
	if s, err := loadSnapshotFile(writeRaw(t, good, good)); err != nil || s.entries() != 2 || s.layers["p.0"].entries() != 2 {
		t.Fatalf("the same two names in Baseline and a Group Policy: %v, want both loaded", err)
	}
	block, keys := []fileBlock{{Log: "1"}}, []fileKeyed{{Key: "a.example"}, {Key: "a.example"}}
	for table, path := range map[string]string{
		"exact":          writeRaw(t, twice),
		"a Group Policy": writeRaw(t, good, twice),
		"wildcard":       craftedSnapshot(t, snapshotHeader{Blocks: 1, Zone: 2}, block, keys),
		"spared":         craftedSnapshot(t, snapshotHeader{Blocks: 1, Spared: 2}, block, keys),
		"allowed":        craftedSnapshot(t, snapshotHeader{White: 2}, []fileWhite{{Key: "a.example"}, {Key: "a.example"}}),
		"TOP1M":          craftedSnapshot(t, snapshotHeader{Top1m: 2}, twice),
	} {
		if s, err := loadSnapshotFile(path); err == nil || s != nil || !strings.Contains(err.Error(), "not in order") {
			t.Errorf("%s: %v, want a refusal", table, err)
		}
	}
}

// A damaged file, even one whose digest was made right again, is refused or loaded, and each name of a loaded one is found: no byte of
// it makes Core stop or read outside a table.
func TestADamagedSnapshotNeverStopsCore(t *testing.T) {
	dns, policy := coretest.Settings()
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	layer := layerOf("p.one", nil, nil)
	layer.Set = listedSet()
	if _, err := WriteSnapshot(path, listedSet(), dns, policy, Policies{Layers: []Layer{layer}}); err != nil {
		t.Fatal(err)
	}
	whole, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	refused, loaded := 0, 0
	for range 1000 {
		file := bytes.Clone(whole[:len(whole)-16])
		at := rand.IntN(len(file))
		file[at] = byte(rand.IntN(256))
		sum := xxh3.Hash128(file).Bytes()
		if err := os.WriteFile(path, append(file, sum[:]...), 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := loadSnapshotFile(path)
		if err != nil {
			refused++
			continue
		}
		loaded++
		for _, part := range []*snapshot{s, s.layers["p.one"]} {
			if part == nil {
				continue
			}
			for _, table := range []*nameTable{&part.listed.data, &part.listed.zone, &part.listed.spared, &part.listed.white, &part.listed.top1m} {
				held := 0
				for rest := table.body; len(rest) > 0; held++ {
					end := nameHead + int(rest[0])
					if n, ok := table.find(string(rest[nameHead:end])); !ok || uint32(n) != binary.LittleEndian.Uint32(rest[1:]) {
						t.Fatalf("byte %d is %d: a name of the table is not found in it", at, file[at])
					}
					rest = rest[end:]
				}
				if held != table.names {
					t.Fatalf("byte %d is %d: %d names, counted %d", at, file[at], held, table.names)
				}
			}
			part.listed.served()
		}
	}
	if refused == 0 || loaded == 0 {
		t.Errorf("%d files refused and %d loaded, want some of each", refused, loaded)
	}
}

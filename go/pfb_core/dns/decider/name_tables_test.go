// The tables of a loaded snapshot's listed names (issue #6819).
package decider

import (
	"bytes"
	"maps"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/zeebo/xxh3"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
)

// tableOf is want as a nameTable.
func tableOf(t *testing.T, want map[string]uint32) *nameTable {
	t.Helper()
	var out bytes.Buffer
	if err := writeNameMap(&out, slices.Sorted(maps.Keys(want)), func(name string) int { return int(want[name]) }); err != nil {
		t.Fatal(err)
	}
	table := &nameTable{}
	if err := table.open(out.Bytes()); err != nil {
		t.Fatal(err)
	}
	return table
}

// A table answers as a map of the same names does: for its names, for names one byte from them, and for others. Names are of any bytes
// and of any length. Several goroutines ask at once, as queries do.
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
			if got, ok := table.find(name); ok != held || got != uint64(number) {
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
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				for name, number := range want {
					if got, ok := table.find(name); !ok || got != uint64(number) {
						t.Errorf("seed %d, size %d: %q is %d, %t beside other look-ups; want %d", seed, size, name, got, ok, number)
						return
					}
				}
			})
		}
		wg.Wait()
	}
}

// fullSnapshot is the bytes of a file with names in each table of Baseline and of a Group Policy.
func fullSnapshot(t testing.TB) []byte {
	t.Helper()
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
	return whole
}

// Each file that is cut, or that differs in one byte, is refused (by loadSnapshotFile or background verifyDigest, and always by CheckSnapshot), for the digest covers all of it.
func TestASnapshotWithAnyByteWrongIsRefused(t *testing.T) {
	whole, path := fullSnapshot(t), filepath.Join(t.TempDir(), "dnsbl.snapshot")
	refused := func(what string, at int, file []byte) {
		t.Helper()
		if err := os.WriteFile(path, file, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := CheckSnapshot(path); err == nil {
			t.Fatalf("CheckSnapshot accepted a file %s byte %d", what, at)
		}
		if s, err := loadSnapshotFile(path); err == nil && s != nil {
			verr := s.backing.verifyDigest(t.Context())
			s.backing.release()
			if verr == nil {
				t.Fatalf("a file %s byte %d passed both open and digest verification", what, at)
			}
		}
	}
	for at := range whole {
		refused("cut at", at, whole[:at])
		file := bytes.Clone(whole)
		file[at] ^= byte(1 + rand.IntN(255))
		refused("damaged in", at, file)
	}
}

// No file stops Core while it loads, also one whose digest is right: it is refused or loaded.
func FuzzALoadOfAnyFileEnds(f *testing.F) {
	whole := fullSnapshot(f)
	f.Add(whole[:len(whole)-16])
	f.Add([]byte{})
	path := filepath.Join(f.TempDir(), "dnsbl.snapshot")
	f.Fuzz(func(t *testing.T, file []byte) {
		sum := xxh3.Hash128(file).Bytes()
		for _, data := range [][]byte{file, append(bytes.Clone(file), sum[:]...)} {
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			s, err := loadSnapshotFile(path)
			if s != nil {
				s.backing.release()
			}
			if (err == nil) == (s == nil) {
				t.Errorf("loadSnapshotFile = %v, %v", s, err)
			}
		}
	})
}

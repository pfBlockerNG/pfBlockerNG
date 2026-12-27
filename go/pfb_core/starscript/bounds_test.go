package starscript

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"go.starlark.net/starlark"
)

// readInput reads an input up to its ceiling and refuses one byte more.
func TestReadInputKeepsToItsCeiling(t *testing.T) {
	const ceiling = 100
	in := filepath.Join(t.TempDir(), "in")
	for name, tc := range map[string]struct {
		size int
		ok   bool
	}{
		"empty":         {0, true},
		"at it":         {ceiling, true},
		"one byte over": {ceiling + 1, false},
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(in, []byte(strings.Repeat("x", tc.size)), 0o644); err != nil {
				t.Fatal(err)
			}
			text, err := readInput(in, ceiling)
			if (err == nil) != tc.ok || (err == nil && len(text) != tc.size) {
				t.Fatalf("readInput(%d bytes) = %d bytes, %v; want ok=%v", tc.size, len(text), err, tc.ok)
			}
			if err != nil && !strings.Contains(err.Error(), "larger than 100 bytes") {
				t.Fatalf("error %q does not name the ceiling", err)
			}
		})
	}
}

// An input that says it is far larger than the ceiling (a sparse file of 1 GiB) is refused before anything is reserved for
// it: readInput allocates a small fraction of the file, where reserving room for the whole file would allocate all of it.
func TestReadInputReservesNothingForAnInputOverItsCeiling(t *testing.T) {
	in := filepath.Join(t.TempDir(), "in")
	f, err := os.Create(in)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(1 << 30); err != nil {
		t.Fatal(err)
	}
	f.Close()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err = readInput(in, 1<<20)
	runtime.ReadMemStats(&after)
	if err == nil || !strings.Contains(err.Error(), "larger than 1048576 bytes") {
		t.Fatalf("readInput(1 GiB, ceiling 1 MiB) = %v, want it refused as too large", err)
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 64<<20 {
		t.Fatalf("readInput allocated %d MiB refusing a 1 GiB input over a 1 MiB ceiling, want under 64 MiB", allocated>>20)
	}
}

// A Request that asks for no ceiling, or for one that is not above zero, gets the default one: a negative value must not
// wrap and switch the watch off.
func TestAMemoryLimitThatIsNotPositiveIsTheDefault(t *testing.T) {
	for requested, want := range map[int64]int64{0: maxChildMemory, -1: maxChildMemory, -1 << 62: maxChildMemory, 1 << 20: 1 << 20, maxChildMemory * 2: maxChildMemory * 2} {
		if got := childMemoryLimit(requested, 0); got != want {
			t.Errorf("childMemoryLimit(%d) = %d, want %d", requested, got, want)
		}
	}
}

// With no ceiling asked for, the child's ceiling is a quarter of the box's physical memory, at most 2 GiB: it bites on a box
// of 1 to 8 GiB, and a box whose memory is unknown keeps 2 GiB. A ceiling the Request asks for stands as it is.
func TestTheDefaultMemoryCeilingIsAQuarterOfThePhysicalMemoryUpTo2GiB(t *testing.T) {
	for _, tc := range []struct{ requested, physical, want int64 }{
		{0, 1 << 30, 256 << 20},
		{0, 2 << 30, 512 << 20},
		{0, 6 << 30, 1536 << 20},
		{0, 8 << 30, 2 << 30},
		{0, 64 << 30, 2 << 30},
		{0, 0, 2 << 30},
		{-1, 1 << 30, 256 << 20},
		{1 << 20, 1 << 30, 1 << 20},
		{4 << 30, 1 << 30, 4 << 30},
	} {
		if got := childMemoryLimit(tc.requested, tc.physical); got != tc.want {
			t.Errorf("childMemoryLimit(%d, physical %d) = %d, want %d", tc.requested, tc.physical, got, tc.want)
		}
	}
}

// The child takes its ceiling from the box's physical memory: on a box of 256 MiB (a ceiling of 64 MiB) a script that holds
// 256 MB, a step at a time, is stopped, and on a box of 64 GiB (a ceiling of 2 GiB) the same script runs to the end.
func TestTheChildTakesItsMemoryCeilingFromThePhysicalMemory(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "x.star")
	const body = "def transform(text):\n    keep = []\n    for i in range(16):\n        keep.append([0] * 1000000)\n    return [str(len(keep))]\n"
	if err := os.WriteFile(script, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	in := filepath.Join(dir, "in")
	if err := os.WriteFile(in, []byte("1.2.3.4\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		physical int64
		ok       bool
	}{{256 << 20, false}, {64 << 30, true}} {
		t.Run(strconv.FormatInt(tc.physical>>20, 10)+" MiB", func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "out")
			req, _ := json.Marshal(Request{Script: script, Dirs: []string{dir}, Call: "transform", Args: json.RawMessage("[]"), Input: in, Output: out})
			cmd := exec.Command(os.Args[0])
			cmd.Env = append(os.Environ(), injectedPhysicalMemory+"="+strconv.FormatInt(tc.physical, 10))
			cmd.Stdin = bytes.NewReader(req)
			log, err := cmd.CombinedOutput()
			if tc.ok {
				if got, _ := os.ReadFile(out); err != nil || string(got) != "16\n" {
					t.Fatalf("on a box of %d MiB: %v, output %q (log %.300q), want the script run to the end", tc.physical>>20, err, got, log)
				}
				return
			}
			if err == nil || !strings.Contains(string(log), "past the child's memory ceiling of 67108864") {
				t.Fatalf("on a box of %d MiB: %v (log %.300q), want the child stopped at its ceiling of 64 MiB", tc.physical>>20, err, log)
			}
		})
	}
}

// A CSV list of 200,000 rows (26 MB) goes through a script under a ceiling of 3.5 times its size. That was not enough while each row left
// a buffer of its own and garbage could take as much as the list, so the largest list of the catalog, of 80 MB, needed more than a box of 1 GB allows (issue #6138).
func TestACSVListFitsInThreeAndAHalfTimesItsSize(t *testing.T) {
	dir := t.TempDir()
	script, in, out := filepath.Join(dir, "x.star"), filepath.Join(dir, "in"), filepath.Join(dir, "out")
	const body = "def transform(text):\n    return [\"%s\" % csv.read_row(line)[0] for line in text.splitlines()]\n"
	const row = "npkducctufgo.example,Domain used by Example - a DGA for 25 Dec 2026,2026-12-25,http://osint.example.com/manual/example-domains.txt\n"
	const rows = 200000
	if err := os.WriteFile(script, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(in, []byte(strings.Repeat(row, rows)), 0o644); err != nil {
		t.Fatal(err)
	}
	req, _ := json.Marshal(Request{Script: script, Dirs: []string{dir}, Call: "transform", Args: json.RawMessage("[]"), Input: in, Output: out})
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), injectedPhysicalMemory+"="+strconv.Itoa(4*rows*len(row)*7/2))
	cmd.Stdin = bytes.NewReader(req)
	log, err := cmd.CombinedOutput()
	if got, _ := os.ReadFile(out); err != nil || string(got) != strings.Repeat("npkducctufgo.example\n", rows) {
		t.Fatalf("%v, %d bytes of output (log %.300q), want every name", err, len(got), log)
	}
}

// json.decode takes a document of up to 2,000,000 arrays and objects and 20,000,000 values, ten times what it took before,
// and refuses one more of either before it parses it.
func TestJSONDecodeTakesUpTo2000000ContainersAnd20000000Values(t *testing.T) {
	list := func(unit string, n int) string { return "[" + strings.Repeat(unit+",", n-1) + unit + "]" }
	for name, tc := range map[string]struct {
		doc  string
		want string // "" = taken
	}{
		"1999999 empty objects (2000000 containers)": {list("{}", 1999999), ""},
		"2000000 empty objects (2000001 containers)": {list("{}", 2000000), "more than 2000000 containers"},
		"1999999 empty arrays (2000000 containers)":  {list("[]", 1999999), ""},
		"2000000 empty arrays (2000001 containers)":  {list("[]", 2000000), "more than 2000000 containers"},
		"20000000 numbers":                           {list("1", 20000000), ""},
		"20000001 numbers":                           {list("1", 20000001), "more than 20000000 items"},
	} {
		t.Run(name, func(t *testing.T) {
			err := jsonRefusal(tc.doc)
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("jsonRefusal = %v, want %q (\"\" = taken)", err, tc.want)
			}
		})
	}
}

// WHEN csv.read_row() has read a line THEN it holds the line no longer: a line is a part of the whole list, which it would keep in memory.
func TestReadRowHoldsNoLineItHasRead(t *testing.T) {
	const size = 32 << 20
	held := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	before := held()
	list := "a,b\n" + strings.Repeat("x", size)
	if _, err := starlark.Call(new(starlark.Thread), csvModule.Members["read_row"], starlark.Tuple{starlark.String(list[:3])}, nil); err != nil {
		t.Fatal(err)
	}
	if after := held(); after > before+size/2 {
		t.Errorf("%d MiB are held after the row was read", (after-before)>>20)
	}
}

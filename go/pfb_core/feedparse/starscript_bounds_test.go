package feedparse

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/starscript"
)

// customChild runs the child on a custom script (a folder of its own) with the given Request fields filled in by the test,
// and returns its status, peak memory in KiB and log. input is written to the input file when size is 0; otherwise the
// input is a sparse file of size bytes.
func customChild(t *testing.T, script, input string, size int64, req starscript.Request) (int, int64, string) {
	t.Helper()
	dir, work := t.TempDir(), t.TempDir()
	path := filepath.Join(dir, "ip_pre_x.star")
	if err := os.WriteFile(path, []byte(script), 0o644); err != nil {
		t.Fatal(err)
	}
	in := filepath.Join(work, "in")
	if size > 0 {
		f, err := os.Create(in)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(size); err != nil {
			t.Fatal(err)
		}
		f.Close()
	} else if err := os.WriteFile(in, []byte(input), 0o644); err != nil {
		t.Fatal(err)
	}
	args, _ := json.Marshal([]string{"_v4"})
	req.Script, req.Dirs, req.Call, req.Args, req.Input, req.Output = path, []string{dir}, "transform", args, in, filepath.Join(work, "out")
	return childRunRequest(t, req)
}

// Every script's input has a ceiling, 128 MiB, 1.6 times the largest feed the package catalogues (82 MB once unpacked):
// an input far larger (a sparse file of 1 GiB) fails the call naming the ceiling. That nothing is reserved for it is
// proven by starscript's TestReadInputReservesNothingForAnInputOverItsCeiling: a reservation is never touched, so the
// child's resident memory cannot show it.
func TestAScriptsInputOverTheCeilingIsRefused(t *testing.T) {
	const script = "def transform(text, family):\n    return [str(len(text))]\n"
	status, rss, log := customChild(t, script, "", 1<<30, starscript.Request{})
	if status == 0 || !strings.Contains(log, "larger than 134217728 bytes") {
		t.Fatalf("a 1 GiB input = status %d (log %.300q), want the call failed saying it is too large", status, log)
	}
	if rss > memScale*(400<<10) {
		t.Errorf("the child peaked at %d MiB refusing it", rss>>10)
	}
}

// json.decode() takes a large legitimate document (250,000 small objects, 6.5 MB) and refuses, before it builds it, one of
// more than 2,000,000 arrays and objects or 20,000,000 values: 16 MiB of empty objects took 3 GiB to build.
func TestJSONDecodeRefusesMoreContainersAndItemsThanARealDocumentHas(t *testing.T) {
	const script = "def transform(text, family):\n    return [str(len(json.decode(text)))]\n"
	repeat := func(unit string, n int) string {
		return "[" + strings.TrimSuffix(strings.Repeat(unit+",", n), ",") + "]"
	}
	for name, tc := range map[string]struct {
		doc  string
		want string // "" = it decodes
	}{
		"250000 small objects":                       {repeat(`{"prefix":"10.0.0.0/24"}`, 250000), ""},
		"2000000 numbers":                            {repeat("1", 2000000), ""},
		"2000000 empty objects (2000001 containers)": {repeat("{}", 2000000), "containers"},
		"2000000 arrays (2000001 containers)":        {repeat("[]", 2000000), "containers"},
		"20000001 numbers":                           {repeat("1", 20000001), "items"},
		"brackets inside a string are no container":  {`["` + strings.Repeat("{[", 4000000) + `"]`, ""},
		"escaped quotes do not end the string":       {`["` + strings.Repeat(`\"{`, 3000000) + `"]`, ""},
		"16 MiB of empty objects":                    {repeat("{}", (16<<20)/3), "containers"},
	} {
		t.Run(name, func(t *testing.T) {
			status, rss, log := customChild(t, script, tc.doc, 0, starscript.Request{})
			if tc.want == "" {
				if status != 0 {
					t.Fatalf("status %d (log %.300q), want it decoded", status, log)
				}
				return
			}
			if status == 0 || !strings.Contains(log, "json.decode: more than") || !strings.Contains(log, tc.want) {
				t.Fatalf("status %d (log %.300q), want json.decode refusing the %s", status, log, tc.want)
			}
			if rss > memScale*(int64(len(tc.doc)>>10)+64<<10) {
				t.Errorf("the child peaked at %d MiB refusing a %d MiB document, want about its text", rss>>10, len(tc.doc)>>20)
			}
		})
	}
}

// A script that grows a step at a time (sixty-four lists of 16 MB, a gigabyte in all) is stopped near a ceiling of 384 MiB,
// not at the end: the ceiling is the child's own, so it holds on FreeBSD, where a data-segment limit did not stop a Go child.
// One operation that allocates 960 MB at once is not stopped before it is made: on a box with one free core the watcher
// runs when the operation ends, so the child can pass its ceiling by one operation, which Starlark limits to 1 GiB.
func TestTheChildStopsAScriptThatGrowsPastItsMemoryCeilingAStepAtATime(t *testing.T) {
	const script = "def transform(text, family):\n    keep = []\n    for i in range(64):\n        keep.append([0] * 1000000)\n    return [str(len(keep))]\n"
	status, rss, log := customChild(t, script, "1.2.3.4\n", 0, starscript.Request{MemoryLimit: 384 << 20})
	if status == 0 {
		t.Fatalf("a script holding a gigabyte under a 384 MiB ceiling ran to the end (peak %d MiB, log %.300q)", rss>>10, log)
	}
	if !strings.Contains(log, "memory ceiling") && !strings.Contains(log, "out of memory") {
		t.Errorf("log %.300q, want it to name the memory ceiling", log)
	}
	if rss > memScale*(640<<10) {
		t.Errorf("the child peaked at %d MiB under a 384 MiB ceiling", rss>>10)
	}
}

// A large feed is read and returned whole under the default ceilings: 20 MiB of addresses, a line each.
func TestA20MiBFeedOfAddressesRunsUnderTheDefaultCeilings(t *testing.T) {
	const script = "def transform(text, family):\n    return [l for l in text.split('\\n') if l]\n"
	var b strings.Builder
	for i := 0; b.Len() < 20<<20; i++ {
		b.WriteString(strconv.Itoa(1+i%222) + "." + strconv.Itoa(i/222%256) + "." + strconv.Itoa(i/56832%256) + "." + strconv.Itoa(i%251) + "\n")
	}
	status, rss, log := customChild(t, script, b.String(), 0, starscript.Request{})
	if status != 0 {
		t.Fatalf("status %d (log %.300q), want the feed read", status, log)
	}
	if rss > memScale*(600<<10) {
		t.Errorf("the child peaked at %d MiB for a 20 MiB feed", rss>>10)
	}
}

// The child's own memory ceiling, 2 GiB, stops a script that allocates 4.8 GB. It takes the memory of a host to prove, so it
// runs only where PFB_TEST_DEFAULT_MEMORY_CEILING is set (not on the smoke box, whose memory it would exhaust), not in the
// unit suites; the ones above prove the mechanism with small ceilings.
func TestTheChildStopsAScriptAtItsDefaultMemoryCeiling(t *testing.T) {
	if os.Getenv("PFB_TEST_DEFAULT_MEMORY_CEILING") == "" {
		t.Skip("set PFB_TEST_DEFAULT_MEMORY_CEILING to allocate 4.8 GB in a child")
	}
	// 30 lists of 160 MB, kept: 4.8 GB, reached a step at a time so the peak shows where the ceiling is.
	const script = "def transform(text, family):\n    keep = []\n    for i in range(30):\n        keep.append([0] * 10000000)\n    return [str(len(keep))]\n"
	status, rss, log := customChild(t, script, "1.2.3.4\n", 0, starscript.Request{})
	if status == 0 {
		t.Fatalf("a script holding 4.8 GB ran to the end (peak %d MiB, log %.300q)", rss>>10, log)
	}
	if rss > 2400<<10 {
		t.Errorf("the child peaked at %d MiB under a 2 GiB ceiling", rss>>10)
	}
	t.Logf("peak %d MiB, status %d, log %.200q", rss>>10, status, log)
}

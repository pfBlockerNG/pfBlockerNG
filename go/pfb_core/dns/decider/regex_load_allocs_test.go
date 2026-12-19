package decider

import (
	"fmt"
	"path/filepath"
	"regexp"
	"runtime"
	"testing"
)

// mallocs is the heap allocations f makes.
func mallocs(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.Mallocs - before.Mallocs
}

// anchoredRule is the i-th of distinct anchored rules RE2 makes a one-pass copy of.
func anchoredRule(i int) string { return fmt.Sprintf(`^ads%d[0-9]x[a-z]+\.tracker\.example$`, i) }

// Core's load measures and serves a rule on one compile: loading a rule more costs fewer allocations than one and a half
// compiles of it, where measuring it again before compiling would cost about two.
func TestCoresLoadCostsOneCompileARule(t *testing.T) {
	load := func(n int) uint64 {
		s := newSnapshot()
		for i := range n {
			s.regexDB.set(fmt.Sprintf("Feed#%d", i), &regexEntry{re: regexp.MustCompile("(?is)" + anchoredRule(i)),
				band: PRIO_FEED_BLOCK, groupOwner: "DNSBL_F", groupOrigin: "custom"})
		}
		path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
		if err := writeSnapshotFile(path, s); err != nil {
			t.Fatal(err)
		}
		return mallocs(func() {
			if _, err := loadSnapshotFile(path); err != nil {
				t.Fatal(err)
			}
		})
	}
	perRule := float64(load(60)-load(20)) / 40
	compile := float64(mallocs(func() {
		for i := range 40 {
			if _, err := compileRegexText(anchoredRule(i), false); err != nil {
				t.Fatal(err)
			}
		}
	})) / 40
	if perRule > 1.5*compile {
		t.Errorf("loading a rule costs %.0f allocations, one compile %.0f; want under one and a half compiles", perRule, compile)
	}
}

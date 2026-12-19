package regexrules

import (
	"runtime"
	"strings"
	"testing"
)

// classAlternation is an anchored alternation of n branches, each a class of 32 lone runes that no other branch holds and a
// digit, so RE2 can build its one-pass copy: each branch's alternation holds the classes of every branch after it. The
// runes are written as they are, not escaped, so that 100 branches stay within the length cap.
func classAlternation(n int) string {
	branches := make([]string, n)
	for i := range branches {
		var class strings.Builder
		for j := range 32 {
			class.WriteRune(rune(0x4E00 + 64*i + 2*j))
		}
		branches[i] = "[" + class.String() + "]0"
	}
	return "^(?:" + strings.Join(branches, "|") + ")$"
}

// A rule whose one-pass bound is past what building the copy may cost is refused on the bound, the copy never built: a
// 100-branch alternation of classes (a bound of about 336,000 entries, some 2 MiB to build) is refused for under 1 MiB,
// while a 40-branch one (about 57,600, within what building may cost) is built and refused on what its copy holds.
func TestARuleFarOverTheOnePassCapIsRefusedUnbuilt(t *testing.T) {
	for _, n := range []int{100, 40} {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		_, err := Measure(classAlternation(n), false)
		runtime.ReadMemStats(&after)
		if err == nil || !strings.Contains(err.Error(), "its one-pass form holds") {
			t.Errorf("Measure(an alternation of %d classes) = %v; want it refused for its one-pass form", n, err)
		}
		spent := after.TotalAlloc - before.TotalAlloc
		if n == 100 && spent > 1<<20 {
			t.Errorf("refusing an alternation of 100 classes allocated %d KiB; want under 1 MiB, the copy unbuilt", spent>>10)
		}
		if n == 40 && spent < 256<<10 {
			t.Errorf("refusing an alternation of 40 classes allocated %d KiB; want the copy built to judge it", spent>>10)
		}
	}
}

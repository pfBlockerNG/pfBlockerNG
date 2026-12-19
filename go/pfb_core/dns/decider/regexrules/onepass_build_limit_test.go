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

// A rule whose one-pass bound is past what building the copy may cost is refused on the bound, the copy never built: twenty
// optional `\pL|\pN` in a row (a bound of 389,500 entries, some 2 MiB to build) is refused for under 1 MiB, while eight
// copies of an alternation of four classes (a bound of 73,776, within what building may cost) are built and refused on what
// their copy holds.
func TestARuleFarOverTheOnePassCapIsRefusedUnbuilt(t *testing.T) {
	for name, pattern := range map[string]string{
		"unbuilt": `^(?:(?:\pL|\pN)?){20}$`,
		"built":   `^(?:\pL0|\pN1|\pS2|\pP3){8}$`,
	} {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		_, err := Measure(pattern, false)
		runtime.ReadMemStats(&after)
		if err == nil || !strings.Contains(err.Error(), "its one-pass form holds") {
			t.Errorf("Measure(%s) = %v; want it refused for its one-pass form", pattern, err)
		}
		spent := after.TotalAlloc - before.TotalAlloc
		if name == "unbuilt" && spent > 1<<20 {
			t.Errorf("refusing %s allocated %d KiB; want under 1 MiB, the copy unbuilt", pattern, spent>>10)
		}
		if name == "built" && spent < 256<<10 {
			t.Errorf("refusing %s allocated %d KiB; want the copy built to judge it", pattern, spent>>10)
		}
	}
}

package regexrules

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
)

// classAlternation is an anchored alternation of n branches, each a class of 32 lone runes that no other branch holds and a
// digit, so RE2 can build its one-pass copy: each branch's alternation holds the classes of every branch after it. The
// runes are written as they are, not escaped.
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

// nestedAlternation is an anchored rule of copies of an alternation of four Unicode classes, each followed by its own
// digit, inside groups nested groups deep: RE2 builds its one-pass copy, and every group holds the classes again there.
func nestedAlternation(groups, copies int) string {
	return fmt.Sprintf(`^(?:%s\pL0|\pN1|\pS2|\pP3%s){%d}$`, strings.Repeat("(", groups), strings.Repeat(")", groups), copies)
}

// A rule whose one-pass bound is past what building the copy may cost is refused on the bound, the copy never built: three
// copies 30 groups deep (a bound of 410,856 entries; RE2 builds a copy of them, about 2.8 MiB) are refused for under
// 1 MiB, while two copies 16 groups deep (a bound of 142,464, within what building may cost) are built and refused on what
// their copy holds.
func TestARuleFarOverTheOnePassCapIsRefusedUnbuilt(t *testing.T) {
	for name, pattern := range map[string]string{
		"unbuilt": nestedAlternation(30, 3),
		"built":   nestedAlternation(16, 2),
	} {
		if built, _ := builtOnePass(pattern, -1); built <= 0 {
			t.Fatalf("RE2 builds no one-pass copy of the %s rule; the test needs one it builds", name)
		}
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		_, err := Measure(pattern, false)
		runtime.ReadMemStats(&after)
		if err == nil || !strings.Contains(err.Error(), "its one-pass form holds") {
			t.Errorf("Measure(the %s rule) = %v; want it refused for its one-pass form", name, err)
		}
		spent := after.TotalAlloc - before.TotalAlloc
		if name == "unbuilt" && spent > 1<<20 {
			t.Errorf("refusing the unbuilt rule allocated %d KiB; want under 1 MiB, the copy unbuilt", spent>>10)
		}
		if name == "built" && spent < 256<<10 {
			t.Errorf("refusing the built rule allocated %d KiB; want the copy built to judge it", spent>>10)
		}
	}
}

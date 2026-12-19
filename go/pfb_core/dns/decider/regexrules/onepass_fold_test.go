package regexrules

import (
	"strings"
	"testing"
	"unicode"
)

// foldedAlternation is an anchored alternation of n two-character branches, each a letter of its own case-fold orbit then a
// digit: no two branches share a first rune once folded, so RE2 builds the one-pass copy, and every letter folds to two or
// three runes there. The letters are written as they are, so that 250 branches stay within the length cap.
func foldedAlternation(n int) string {
	seen := map[rune]bool{}
	var branches []string
	for r := rune('A'); len(branches) < n; r++ {
		if unicode.SimpleFold(r) == r || seen[r] {
			continue
		}
		for f := unicode.SimpleFold(r); !seen[f]; f = unicode.SimpleFold(f) {
			seen[f] = true
		}
		branches = append(branches, string(r)+"0")
	}
	return "^(?:" + strings.Join(branches, "|") + ")$"
}

// RE2's one-pass copy holds every case-folded letter as each of its runes, and every single rune as a range of two: the
// charge covers what a case-folded alternation keeps, and one of 250 branches (753 instructions, kept about 1.1 MiB) is over
// the range cap.
func TestAFoldedAlternationIsChargedItsOnePassCopy(t *testing.T) {
	for _, n := range []int{60, 100} {
		pattern := foldedAlternation(n)
		if got, heap := RetainedBytes(pattern, false), retainedHeap(t, pattern); got < heap {
			t.Errorf("RetainedBytes(a folded alternation of %d branches) = %d; want at least the %d bytes it keeps", n, got, heap)
		}
	}
	if _, err := Compile(foldedAlternation(250), false); err == nil ||
		!strings.Contains(err.Error(), "its one-pass form holds") || !strings.Contains(err.Error(), "over the 32768-entry cap") {
		t.Errorf("Compile(a folded alternation of 250 branches) = %v; want it refused for its one-pass form", err)
	}
}

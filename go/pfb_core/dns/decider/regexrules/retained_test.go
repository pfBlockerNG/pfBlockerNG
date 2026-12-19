package regexrules

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
)

// retainedHeap is what the rule Compile serves for pattern keeps on the heap, measured after a collection on each side.
// Two collections come first: the first leaves what earlier tests put in a sync.Pool in its second-chance cache, the second frees
// it, so the measure does not depend on the tests before it.
func retainedHeap(t *testing.T, pattern string) uint64 {
	t.Helper()
	var before, after runtime.MemStats
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&before)
	re, err := Compile(pattern, false)
	if err != nil {
		t.Fatalf("Compile(%.40q...) = %v; want it served", pattern, err)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(re)
	if after.HeapAlloc <= before.HeapAlloc {
		t.Fatalf("Compile(%.40q...) kept nothing measurable (%d -> %d)", pattern, before.HeapAlloc, after.HeapAlloc)
	}
	return after.HeapAlloc - before.HeapAlloc
}

// The charge covers what a served rule keeps: its pattern text (a `{0}` group compiles to nothing but the text stays, as
// do capture names; digits and underscores, which have no case fold, keep these rules within the range width, and their length within its cap), every capture group, the one-pass copy RE2 makes of an anchored rule (ranges copied per instruction,
// even where a repeat shares them), and ranges that case folding widens.
func TestRetainedBytesCoversWhatAServedRuleKeeps(t *testing.T) {
	var named strings.Builder
	for i := range 300 {
		fmt.Fprintf(&named, "(?P<n%d>x)", i)
	}
	for name, pattern := range map[string]string{
		"a {0} group":             "(?:" + strings.Repeat("0", 16_000) + "){0}",
		"a long capture name":     "(?P<" + strings.Repeat("_", 16_000) + ">x)",
		"300 named groups":        named.String(),
		"anchored, one-pass":      "^" + strings.Repeat(`(?:\pL|\pN)`, 4) + "$",
		"anchored repeat":         `^\pL{4}$`,
		"anchored nested groups":  "^" + strings.Repeat("(", 300) + `[a-z]` + strings.Repeat(")", 300) + "$",
		"anchored alternations":   "^" + strings.Repeat(`(?:0|1)`, 330) + "$",
		"folded ranges":           strings.Repeat(`[k-s]x`, 450),
		"a class-heavy rule":      strings.Repeat(`\pL`, 5),
		"a long literal":          strings.Repeat("a", 990),
		"a repetition-heavy rule": `(?:\w?){498}!`,
	} {
		if got, heap := RetainedBytes(pattern, false), retainedHeap(t, pattern); got < heap {
			t.Errorf("RetainedBytes(%s) = %d; want at least the %d bytes it keeps", name, got, heap)
		}
	}
}

// The charge stays near what a rule keeps: a repeated class within 8 times.
func TestRetainedBytesStaysNearWhatARuleKeeps(t *testing.T) {
	pattern := `\pL{5}`
	if got, heap := RetainedBytes(pattern, false), retainedHeap(t, pattern); got > 8*heap {
		t.Errorf("RetainedBytes(`\\pL{5}`) = %d; want within 8 times the %d bytes it keeps", got, heap)
	}
}

// An empty pattern is not served, so it keeps nothing.
func TestRetainedBytesOfAnEmptyPatternIsZero(t *testing.T) {
	if got := RetainedBytes("", false); got != 0 {
		t.Errorf(`RetainedBytes("") = %d; want 0, as Compile does not serve it`, got)
	}
}

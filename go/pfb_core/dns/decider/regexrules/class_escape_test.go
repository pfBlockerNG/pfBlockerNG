package regexrules

import (
	"runtime"
	"strings"
	"testing"
)

// Parsing a Unicode class escape (`\pL`, `\PN`, `\p{Greek}`) builds its whole rune table, about 20 KB folded, before any
// program bound can be checked, and a large table costs a parse of up to about a fifth of a millisecond. The cap is 4
// escapes: no regex rule RE2 accepts in the 193 feeds of the catalog and the common ad-block lists holds one. A rule of
// more is refused unparsed, so refusing it costs little, and a class that unions them is refused too.
func TestARuleOfManyClassEscapesIsRefusedUnparsed(t *testing.T) {
	if REGEX_MAX_CLASS_ESCAPES != 4 {
		t.Fatalf("REGEX_MAX_CLASS_ESCAPES = %d; want 4", REGEX_MAX_CLASS_ESCAPES)
	}
	for name, pattern := range map[string]string{
		"`\\pL` x 300":                strings.Repeat(`\pL`, 300),
		"one class of 300 `\\pL`":     "[" + strings.Repeat(`\pL`, 300) + "]",
		"one class of 5 `\\P{Greek}`": "[" + strings.Repeat(`\P{Greek}`, 5) + "]",
	} {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		_, err := Compile(pattern, false)
		runtime.ReadMemStats(&after)
		if err == nil || !strings.Contains(err.Error(), "escape") {
			t.Errorf("Compile(%s) = %v; want it refused for its class escapes", name, err)
		}
		if spent := after.TotalAlloc - before.TotalAlloc; spent > 1<<20 {
			t.Errorf("refusing %s allocated %d KiB; want at most 1 MiB", name, spent>>10)
		}
	}
}

// Up to 4 class escapes are served when the program is within the bounds, and an escaped backslash before a `p` is a
// literal, not a class escape.
func TestFourClassEscapesAreServed(t *testing.T) {
	for name, pattern := range map[string]string{
		"one class of 4 `\\P{Greek}`": "[" + strings.Repeat(`\P{Greek}`, 4) + "]",
		"40 literal `\\pa`":           strings.Repeat(`\\pa`, 40),
	} {
		if _, err := Compile(pattern, false); err != nil {
			t.Errorf("Compile(%s) = %v; want it served", name, err)
		}
	}
}

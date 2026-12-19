package regexrules

import (
	"runtime"
	"strings"
	"testing"
)

// Parsing a Unicode class escape (`\pL`, `\PN`, `\p{Greek}`) builds its whole rune table, about 20 KB folded, before any
// program bound can be checked. A rule of more than 32 of them is refused unparsed, so refusing it costs little, and a class
// that unions them is refused too.
func TestARuleOfManyClassEscapesIsRefusedUnparsed(t *testing.T) {
	for name, pattern := range map[string]string{
		"`\\pL` x 2,000":               strings.Repeat(`\pL`, 2000),
		"one class of 2,000 `\\pL`":    "[" + strings.Repeat(`\pL`, 2000) + "]",
		"one class of 33 `\\P{Greek}`": "[" + strings.Repeat(`\P{Greek}`, 33) + "]",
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

// Up to 32 class escapes are served when the program is within the bounds, and an escaped backslash before a `p` is a
// literal, not a class escape.
func TestThirtyTwoClassEscapesAreServed(t *testing.T) {
	for name, pattern := range map[string]string{
		"one class of 32 `\\pL`": "[" + strings.Repeat(`\pL`, 32) + "]",
		"40 literal `\\pa`":      strings.Repeat(`\\pa`, 40),
	} {
		if _, err := Compile(pattern, false); err != nil {
			t.Errorf("Compile(%s) = %v; want it served", name, err)
		}
	}
}

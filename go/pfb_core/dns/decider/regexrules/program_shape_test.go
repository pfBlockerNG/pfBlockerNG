package regexrules

import (
	"errors"
	"runtime"
	"strings"
	"testing"
)

// A bounded repeat of any shape is refused before it expands: an optional or open lower bound, and an alternation, cost
// as many copies as their upper bound.
func TestANestedRepeatOfAnyShapeIsRefusedBeforeItExpands(t *testing.T) {
	for name, pattern := range map[string]string{
		"{0,1000}":            "(?:" + strings.Repeat("a", 2000) + "){0,1000}",
		"{1,1000}":            "(?:" + strings.Repeat("a", 500) + "){1,1000}",
		"an empty branch":     "(?:|" + strings.Repeat("a", 2000) + "){1000}",
		"a short branch":      "(?:x|" + strings.Repeat("a", 2000) + "){1000}",
		"within 200 chars":    "(?:" + strings.Repeat("a", 180) + "){0,1000}",
		"classes within 200":  "(?:" + strings.Repeat(`\pL`, 62) + "){0,1000}",
		"an open upper bound": "(?:" + strings.Repeat("a", 2000) + "){999,}",
	} {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		_, err := Compile(pattern, false)
		runtime.ReadMemStats(&after)
		if err == nil {
			t.Errorf("Compile(%s) served it; want it refused", name)
		}
		if spent := after.TotalAlloc - before.TotalAlloc; spent > 8<<20 {
			t.Errorf("refusing %s allocated %d MiB; want at most 8 MiB", name, spent>>20)
		}
	}
}

// Each bound is checked on its own: a rule over 5,000 instructions only once expanded, and a rule whose one-pass form
// copies a class to every instruction before it, are refused.
func TestEachProgramBoundRefusesOnItsOwn(t *testing.T) {
	for name, pattern := range map[string]string{
		"5,203 instructions, about 2,600 before expansion": `(?:\w?){1000}(?:\w?){1000}(?:\w?){600}!`,
		"a class behind 980 word boundaries":               `^(?:\b){980}\pL$`,
		"6,000 characters of \\pL, uncapped":               strings.Repeat(`\pL`, 2000),
	} {
		var over *OverBound
		if _, err := Compile(pattern, false); !errors.As(err, &over) || !over.Program {
			t.Errorf("Compile(%s, uncapped) = %v; want it refused for its program", name, err)
		}
	}
}

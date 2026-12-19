package regexrules

import (
	"bytes"
	"errors"
	"fmt"
	"regexp/syntax"
	"runtime"
	"strings"
	"testing"
)

// programSize is the instructions syntax.Compile gives pattern's simplified parse, under a served rule's (?is).
func programSize(t *testing.T, pattern string) int {
	t.Helper()
	re, err := syntax.Parse("(?is)"+pattern, syntax.Perl)
	if err != nil {
		t.Fatal(err)
	}
	prog, err := syntax.Compile(re.Simplify())
	if err != nil {
		t.Fatal(err)
	}
	return len(prog.Inst)
}

// A rule whose compiled program is large costs every uncached query it is scanned for, however short its text: a rule over
// 5,000 instructions, or whose character classes hold more than 32,768 range entries, is not served, with a reason that says
// so.
func TestARuleOverTheProgramCapsIsNotServed(t *testing.T) {
	for name, pattern := range map[string]string{
		"41 characters, 5,203 instructions":   `(?:\w?){1000}(?:\w?){1000}(?:\w?){600}!`,
		"170 characters, 26,003 instructions": strings.Repeat(`(?:\w?){1000}`, 13) + "!",
		"`\\pL` x 2000":                       strings.Repeat(`\pL`, 2000),
		"`\\pL{50}` (68,500 range entries)":   `\pL{50}`,
		"anchored `\\pL{990}`":                `^\pL{990}$`,
	} {
		var over *OverBound
		if _, err := Compile(pattern, false); !errors.As(err, &over) || !over.Program {
			t.Errorf("Compile(%s) = %v; want it refused for its program's size", name, err)
		}
	}
}

// A bounded repeat of a long group is refused before it is expanded: refusing it costs little.
func TestANestedRepeatIsRefusedBeforeItExpands(t *testing.T) {
	pattern := "(?:" + strings.Repeat("a", 2000) + "){1000}"
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err := Compile(pattern, false)
	runtime.ReadMemStats(&after)
	if err == nil {
		t.Fatal("Compile of a 2,000-character group repeated 1,000 times served it; want it refused")
	}
	if spent := after.TotalAlloc - before.TotalAlloc; spent > 16<<20 {
		t.Errorf("refusing it allocated %d MiB; want at most 16 MiB", spent>>20)
	}
}

// The measured realistic rules compile to 3 to 55 instructions and at most a few thousand range entries (an IDN rule of
// three Unicode classes holds 4,305), a long literal alternation behind ^ to 386 instructions, and a rule just under the
// instruction cap is served too.
func TestRealisticRulesAreUnderTheProgramCaps(t *testing.T) {
	words := make([]string, 120)
	for i := range words {
		words[i] = fmt.Sprintf("w%03dq", i)
	}
	for _, pattern := range []string{
		`^ads?[0-9]*\.`,
		`^(.+\.)?ad[sx]?[0-9]*\.tracker\.example$`,
		`^(?:[a-z0-9-]+\.)*(?:doubleclick|googlesyndication|adservice)\.(?:com|net)$`,
		`^[a-z]{8,12}\.(?:xyz|top|club)$`,
		`(^|\.)ad(s|v|server)?[0-9-]*\.`,
		`^[\pL\pN-]+\.example$`,
		`^xn--[\pL\pN-]+\.(?:[\pL]{2,})$`,
		`^(?:` + strings.Join(words, "|") + `)\.example$`,
		`(?:\w?){498}!`,
	} {
		if _, err := Compile(pattern, false); err != nil {
			t.Errorf("Compile(%.40q) (%d instructions) = %v; want it served", pattern, programSize(t, pattern), err)
		}
	}
}

// The save-time check refuses what the decider would not serve: a rule over the program cap, and only it.
func TestCheckRefusesARuleOverTheProgramCap(t *testing.T) {
	var list strings.Builder
	list.WriteString(`(?:\w?){1000}(?:\w?){1000}(?:\w?){600}!` + "\n")
	for range 60 {
		list.WriteString(`(?:\w?){449}!` + "\n")
	}
	var out bytes.Buffer
	ok, err := Check(strings.NewReader(list.String()), false, &out)
	if err != nil || ok || !strings.HasPrefix(out.String(), "line 1: ") || !strings.Contains(out.String(), "instruction") ||
		strings.Count(out.String(), "\n") != 1 {
		t.Errorf("Check = %v, %v, %q; want line 1 alone refused, for its program size", ok, err, out.String())
	}
}

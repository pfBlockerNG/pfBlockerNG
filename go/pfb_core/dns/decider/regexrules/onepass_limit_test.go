package regexrules

import (
	"regexp/syntax"
	"strings"
	"testing"
)

// RE2 builds no one-pass copy of a program of 1,000 instructions or more, so no one-pass bound refuses it: an anchored rule
// of over 1,000 instructions whose bound is far over the range cap (twenty optional Unicode classes in a row, then a
// repeated letter) is served.
func TestAnAnchoredRuleOfAThousandInstructionsHasNoOnePassBound(t *testing.T) {
	pattern := `^(?:(?:\pL|\pN)?){20}a{1000}$`
	parsed, err := syntax.Parse(pattern, syntax.Perl|syntax.FoldCase|syntax.DotNL)
	if err != nil {
		t.Fatal(err)
	}
	prog, err := syntax.Compile(parsed.Simplify())
	if err != nil {
		t.Fatal(err)
	}
	if len(prog.Inst) < _ONE_PASS_MAX_INSTS || onePassRanges(prog) <= REGEX_MAX_RANGES {
		t.Fatalf("%s: %d instructions, bound %d; the test needs 1,000 or more and a bound over the cap", pattern, len(prog.Inst),
			onePassRanges(prog))
	}
	if _, err := Compile(pattern, false); err != nil {
		t.Errorf("Compile(an anchored rule of over 1,000 instructions) = %v; want it served", err)
	}
}

// The one-pass copy is charged exactly where RE2 builds one: an anchored program of 999 instructions has it, one of 1,000
// does not.
func TestTheOnePassCopyIsChargedOnlyUnderAThousandInstructions(t *testing.T) {
	for literal, want := range map[int]bool{995: true, 996: false} {
		p, err := Measure("^"+strings.Repeat("a", literal)+"$", false)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.OnePass > 0; got != want || p.Insts != literal+4 {
			t.Errorf("Measure(^a{%d}$) = %d instructions, one-pass %d; want %d instructions and a one-pass copy %v",
				literal, p.Insts, p.OnePass, literal+4, want)
		}
	}
}

// What a rule of 1,000 instructions keeps stays within its charge, which has no one-pass copy: should RE2 ever build one
// for so long a program (here 1,000 copies of a folded `\pL`'s ranges), this fails.
func TestALongAnchoredProgramKeepsNoOnePassCopy(t *testing.T) {
	pattern := `^(?:\b){1000}\pL$`
	if got, heap := RetainedBytes(pattern, false), retainedHeap(t, pattern); got < heap {
		t.Errorf("RetainedBytes(%s) = %d; want at least the %d bytes it keeps", pattern, got, heap)
	}
}

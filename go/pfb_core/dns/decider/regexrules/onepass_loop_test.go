package regexrules

import (
	"fmt"
	"regexp/syntax"
	"strings"
	"testing"
)

// loneRunes is a class of n CJK runes, none next to another and none with a case fold.
func loneRunes(n int) string {
	var class strings.Builder
	class.WriteString("[")
	for j := range n {
		fmt.Fprintf(&class, `\x{%X}`, 0x4E00+2*j)
	}
	return class.String() + "]"
}

// RE2 merges an alternation inside a loop again once the loop's body is built, so a looped rule's one-pass copy can hold
// about twice its bound: a rule whose copy holds 58,840 entries (bound 30,840) is refused, and a 71-character one is charged
// the 14,758 entries its copy holds (bound 7,586).
func TestALoopedRuleIsJudgedByTheCopyRE2Builds(t *testing.T) {
	looped := `^(?:(?:((((((((` + loneRunes(1400) + `))))))))(?:b)*?)?)+$`
	if _, err := Compile(looped, false); err == nil ||
		!strings.Contains(err.Error(), "its one-pass form holds 58840 character-range entries, over the 32768-entry cap") {
		t.Errorf("Compile(a looped rule whose copy holds 58,840 entries) = %v; want it refused for its one-pass form", err)
	}
	short := `^(?:(?:` + strings.Repeat("(", 20) + `[\pN\p{Han}]` + strings.Repeat(")", 20) + `(?:b)*?)?)+$`
	if p, err := Measure(short, false); err != nil || p.OnePass != 14_758 {
		t.Errorf("Measure(a 71-character looped rule) = %+v, %v; want it served, charged the 14,758 entries of its copy", p, err)
	}
}

// The bound is at least what RE2 builds for a rule without a loop, each lone rune a range of two entries, folded or not:
// it decides which rules are built at all.
func TestTheOnePassBoundCoversTheCopyOfALoopFreeRule(t *testing.T) {
	branches := make([]string, 200)
	for i := range branches {
		branches[i] = fmt.Sprintf(`\x{%X}0`, 0x4E00+2*i)
	}
	for name, pattern := range map[string]string{
		"200 branches of a lone CJK rune and a digit": "^(?:" + strings.Join(branches, "|") + ")$",
		"100 branches of a folded letter and a digit": foldedAlternation(100),
		"30 branches of a class and a digit":          classAlternation(30),
		"20 letters":                                  `^\pL{20}$`,
	} {
		parsed, err := syntax.Parse(pattern, syntax.Perl|syntax.FoldCase)
		if err != nil {
			t.Fatal(err)
		}
		prog, err := syntax.Compile(parsed.Simplify())
		if err != nil {
			t.Fatal(err)
		}
		built, _ := builtOnePass(pattern, -1)
		if bound := onePassRanges(prog); built <= 0 || bound < built {
			t.Errorf("%s: bound %d, built copy %d; want a built copy, and the bound at least it", name, bound, built)
		}
	}
}

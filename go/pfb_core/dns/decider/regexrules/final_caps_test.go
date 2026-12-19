package regexrules

import (
	"fmt"
	"strings"
	"testing"
)

// literalOfInsts is a rule of one letter repeated, whose case-insensitive program holds exactly insts instructions: written
// as repeats of at most 1,000 (RE2's limit), it stays within the length cap.
func literalOfInsts(t *testing.T, insts int) string {
	t.Helper()
	for n := insts - 4; n <= insts; n++ {
		pattern := strings.Repeat("a{1000}", n/1000) + fmt.Sprintf("a{%d}", n%1000)
		if programSize(t, pattern) == insts {
			return pattern
		}
	}
	t.Fatalf("no literal compiles to %d instructions", insts)
	return ""
}

// The cap on a rule's program is 5,000 instructions, pinned at both sides of its edge by a literal number, so a change of the
// cap cannot go unnoticed: a rule of 5,000 is served, a rule of 5,001 is refused with the cap in its reason.
func TestTheProgramCapIsFiveThousandInstructions(t *testing.T) {
	if _, err := Compile(literalOfInsts(t, 5000), false); err != nil {
		t.Errorf("Compile(a rule of 5,000 instructions) = %v; want it served", err)
	}
	if _, err := Compile(literalOfInsts(t, 5001), false); err == nil || !strings.Contains(err.Error(), "5001 instructions, over the 5000-instruction cap") {
		t.Errorf("Compile(a rule of 5,001 instructions) = %v; want it refused at the 5,000-instruction cap", err)
	}
}

// Ordinary rules are served: an anchored alternation of a hundred eight-letter words (over 1,000 instructions) and a
// host-name rule of up to eight labels of 1 to 63 characters (over 1,000 instructions, and over 12,000 range entries once
// RE2 makes it one-pass).
func TestOrdinaryRulesOfARealisticSizeAreServed(t *testing.T) {
	words := make([]string, 112)
	for i := range words {
		words[i] = fmt.Sprintf("%c%c%c%c%c%c%c%c", 'a'+i%26, 'a'+(i/26)%26, 'b'+i%7, 'c'+i%5, 'd'+i%11, 'e'+i%3, 'f'+i%13, 'g'+i%9)
	}
	for name, pattern := range map[string]string{
		"an alternation of 112 eight-letter words":   "^(" + strings.Join(words, "|") + ")$",
		"labels of 1 to 63 characters, up to 8 deep": `^([a-z0-9-]{1,63}\.){1,8}xyz$`,
	} {
		if size := programSize(t, pattern); size <= 1000 {
			t.Fatalf("%s is %d instructions; the test needs more than 1,000", name, size)
		}
		if _, err := Compile(pattern, false); err != nil {
			t.Errorf("Compile(%s) = %v; want it served", name, err)
		}
	}
}

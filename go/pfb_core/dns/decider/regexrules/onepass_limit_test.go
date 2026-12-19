package regexrules

import (
	"fmt"
	"strings"
	"testing"
)

// An anchored alternation of 500 eight-letter words compiles to about 4,500 instructions, within the program cap. RE2 builds
// no one-pass copy of a program of 1,000 instructions or more, so no one-pass bound refuses it: it is served.
func TestAnAnchoredAlternationOfFiveHundredWordsIsServed(t *testing.T) {
	words := make([]string, 500)
	for i := range words {
		words[i] = fmt.Sprintf("%c%c%c%c%c%c%c%c", 'a'+i%26, 'a'+(i/26)%26, 'b'+i%7, 'c'+i%5, 'd'+i%11, 'e'+i%3, 'f'+i%13, 'g'+i%9)
	}
	pattern := "^(" + strings.Join(words, "|") + ")$"
	if _, err := Compile(pattern, false); err != nil {
		t.Errorf("Compile(an anchored alternation of 500 words) = %v; want it served", err)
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

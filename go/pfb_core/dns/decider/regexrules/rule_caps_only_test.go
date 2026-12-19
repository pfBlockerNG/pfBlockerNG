package regexrules

import (
	"bytes"
	"fmt"
	"regexp/syntax"
	"strings"
	"testing"
)

// rangeEntries is the rune-range entries the instructions of the simplified case-insensitive program of pattern hold.
func rangeEntries(t *testing.T, pattern string) int {
	t.Helper()
	re, err := syntax.Parse("(?i)"+pattern, syntax.Perl)
	if err != nil {
		t.Fatal(err)
	}
	prog, err := syntax.Compile(re.Simplify())
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, inst := range prog.Inst {
		n += len(inst.Rune)
	}
	return n
}

// classRule is an unanchored rule whose program holds exactly entries range entries: letters folded `\pL`, a class of
// lone CJK runes that no case fold touches repeated, and a digit to fix the parity. The runes are written as they are and
// the class repeated, so the rule stays within the length cap.
func classRule(t *testing.T, letters, entries int) string {
	t.Helper()
	for singles := 1; singles < 64; singles++ {
		var class strings.Builder
		for i := range singles {
			class.WriteRune(rune(0x4E00 + 2*i))
		}
		for repeats := 1; repeats <= 1000; repeats++ {
			for digits := 0; digits < 2; digits++ {
				pattern := fmt.Sprintf(`\pL{%d}[%s]{%d}`, letters, class.String(), repeats) + strings.Repeat("1", digits)
				if rangeEntries(t, pattern) == entries {
					return pattern
				}
			}
		}
	}
	t.Fatalf("no rule of %d letters holds %d range entries", letters, entries)
	return ""
}

// The cap on a rule's range entries, and on those of its one-pass copy, is 32,768, pinned at both sides of its edge by a
// literal number: a rule that holds 32,768 is served, one that holds 32,769 is refused with the cap in its reason.
func TestTheRangeCapIsThirtyTwoThousandSevenHundredSixtyEightEntries(t *testing.T) {
	if _, err := Compile(classRule(t, 23, 32_768), false); err != nil {
		t.Errorf("Compile(a rule of 32,768 range entries) = %v; want it served", err)
	}
	if _, err := Compile(classRule(t, 23, 32_769), false); err == nil ||
		!strings.Contains(err.Error(), "32769 character-range entries, over the 32768-entry cap") {
		t.Errorf("Compile(a rule of 32,769 range entries) = %v; want it refused at the 32,768-entry cap", err)
	}
}

// A rule small in instructions but large in memory is refused on its own: `^\pL{40}$` is 44 instructions and keeps about
// 380 KiB (each folded `\pL` holds 1,370 ranges, copied again in its one-pass form), while `^[a-z]{40}$`, the same 44
// instructions over ASCII, keeps about 8 KiB and is served. `^\pL{23}$` holds 31,510 entries, under the cap, but its one-pass
// copy holds 32,880, over it.
func TestARuleSmallInInstructionsButLargeInMemoryIsRefused(t *testing.T) {
	for pattern, reason := range map[string]string{
		`^\pL{40}$`: "54800 character-range entries, over the 32768-entry cap",
		`^\pL{23}$`: "its one-pass form holds 32880 character-range entries, over the 32768-entry cap",
	} {
		if _, err := Compile(pattern, false); err == nil || !strings.Contains(err.Error(), reason) {
			t.Errorf("Compile(%s) = %v; want it refused: %q", pattern, err, reason)
		}
	}
	if _, err := Compile(`^[a-z]{40}$`, false); err != nil {
		t.Errorf("Compile(^[a-z]{40}$) = %v; want it served", err)
	}
}

// The realistic rules stay served under the memory bound: an anchored alternation of a hundred eight-letter words (one-pass
// copy 25,052 entries, each letter charged as its case-folded runes), a host-name rule of up to eight labels (6,059 entries)
// and an IDN rule of three Unicode classes (one-pass copy 7,250 entries). A plain rule at the 5,000-instruction cap is served
// too: the memory bound refuses no rule for its instructions.
func TestRealisticRulesAndAPlainRuleAtTheInstructionCapAreServed(t *testing.T) {
	words := make([]string, 100)
	for i := range words {
		words[i] = fmt.Sprintf("%c%c%c%c%c%c%c%c", 'a'+i%26, 'a'+(i/26)%26, 'b'+i%7, 'c'+i%5, 'd'+i%11, 'e'+i%3, 'f'+i%13, 'g'+i%9)
	}
	for name, pattern := range map[string]string{
		"an alternation of 100 eight-letter words":   "^(" + strings.Join(words, "|") + ")$",
		"labels of 1 to 63 characters, up to 8 deep": `^([a-z0-9-]{1,63}\.){1,8}xyz$`,
		"an IDN rule of three Unicode classes":       `^xn--[\pL\pN-]+\.(?:[\pL]{2,})$`,
		"a plain rule of 5,000 instructions":         literalOfInsts(t, 5000),
	} {
		p, err := Measure(pattern, false)
		if err != nil {
			t.Errorf("Measure(%s) = %v; want it served", name, err)
			continue
		}
		if most := max(p.Ranges, p.OnePass); most > 28_000 && name != "a plain rule of 5,000 instructions" {
			t.Errorf("%s holds %d range entries; want it served with room under the cap", name, most)
		}
	}
}

// The save-time check judges each rule on its own: rules that add up to about 60,000 instructions are all served, and none
// is reported for the rules before it.
func TestCheckServesAListWhateverItsRulesAddUpTo(t *testing.T) {
	var list strings.Builder
	for range 60 {
		list.WriteString(`(?:\w?){498}!` + "\n")
	}
	var out bytes.Buffer
	if ok, err := Check(strings.NewReader(list.String()), false, &out); err != nil || !ok || out.Len() != 0 {
		t.Errorf("Check(60 rules of 999 instructions) = %v, %v, report %q; want every rule served", ok, err, out.String())
	}
}

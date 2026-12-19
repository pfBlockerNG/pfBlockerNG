package regexrules

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode"
)

// _FOLD_LO and _FOLD_HI are the runes RE2's parser walks one by one to case-fold a character range: the first and the last
// rune whose case folds to another, as Go's regexp/syntax keeps them (minFold, maxFold).
func TestTheFoldSpanIsTheRunesThatFold(t *testing.T) {
	lo, hi := rune(-1), rune(-1)
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if unicode.SimpleFold(r) != r {
			if lo < 0 {
				lo = r
			}
			hi = r
		}
	}
	if lo != _FOLD_LO || hi != _FOLD_HI {
		t.Errorf("runes that fold span %#x..%#x; want the bound's span %#x..%#x", lo, hi, _FOLD_LO, _FOLD_HI)
	}
}

// foldSpanRange is the widest range RE2 still case-folds rune by rune: one rune short of the fold span at each end.
const foldSpanRange = `\x{42}-\x{1E942}`

// A rule's explicit character ranges are case-folded rune by rune when the rule is parsed, whatever the program they
// compile to. The rune width they are walked over is bounded before parsing, at 65,536 runes: a feed at the caps on its
// rules and instructions, every rule at this width, loads in about 23 s on the review worker (about 100 s at two fold spans),
// and the widest realistic class, a CJK block, walks 20,992. A rule at the cap is served; one rune more is refused, for its
// size, without being parsed.
func TestTheRangeWidthOfARuleIsBoundedBeforeParsing(t *testing.T) {
	if REGEX_MAX_RANGE_WIDTH != 65_536 {
		t.Fatalf("REGEX_MAX_RANGE_WIDTH = %d; want 65,536", REGEX_MAX_RANGE_WIDTH)
	}
	atCap := `[\x{42}-\x{10041}]`
	if got := rangeWidth(atCap); got != REGEX_MAX_RANGE_WIDTH {
		t.Fatalf("rangeWidth(a range of 65,536 runes) = %d; want %d", got, REGEX_MAX_RANGE_WIDTH)
	}
	if _, err := Compile(atCap, false); err != nil {
		t.Errorf("Compile(a rule at the cap) = %v; want it served", err)
	}
	overCap := atCap + "[A]"
	if got := rangeWidth(overCap); got != REGEX_MAX_RANGE_WIDTH+1 {
		t.Errorf("rangeWidth(one rune more) = %d; want %d", got, REGEX_MAX_RANGE_WIDTH+1)
	}
	_, err := Compile(overCap, false)
	var over *OverBound
	if !errors.As(err, &over) || !over.Program || !strings.Contains(err.Error(), "range") {
		t.Errorf("Compile(one rune over the cap) = %v; want it refused for its size, naming its character ranges", err)
	}
}

// What RE2 walks is counted: each rune of a class's ranges and single runes inside the fold span, in a negated class too,
// and the runes of a Perl (`\w`) or POSIX (`[:alpha:]`) class; outside a class, each literal rune whose case folds to
// another, written or escaped or quoted by \Q...\E, three times (RE2 merges an alternation of such runes into a class it
// folds rune by rune, at about three times the cost of a range's rune). What it does not walk is not: a range that holds the whole fold span (RE2 keeps it as it is), the part of a range
// outside the span, a Unicode class escape (bounded on its own), and a rune with no case fold.
func TestTheRangeWidthCountsWhatRE2Walks(t *testing.T) {
	for pattern, want := range map[string]int{
		`[\x{0}-\x{10FFFF}]`:            0,
		`[\x{1E944}-\x{10FFFF}]`:        0,
		`[\x{0}-\x{40}]`:                0,
		`[\x{0}-\x{41}]`:                1,
		`\[a-z\]`:                       6,
		`\Q[a-z]\E`:                     6,
		`[a-z]`:                         26,
		`[^a-z]`:                        26,
		`[]a-c]`:                        4,
		`[-a-c]`:                        3,
		`[a-c-]`:                        3,
		`[\x61-\x63]`:                   3,
		`[\141-\143]`:                   3,
		`[\[-\]]`:                       3,
		`[[:alpha:]a-c]`:                55,
		`\w+\.[[:^lower:]]`:             79,
		`[\pLa-c]`:                      3,
		`[\da-c\]]`:                     4,
		`[а-яё]`:                        33,
		`[\x{4E00}-\x{9FFF}]`:           0x9FFF - 0x4E00 + 1,
		"[" + foldSpanRange + "]":       0x1E942 - 0x42 + 1,
		`a[b]c\Q[x-z]`:                  13,
		`(?:[a-c]|[d-f])\.[0-9]{2,}x`:   9,
		`^ads?[0-9]*\.(?:example|test)`: 42,
		`[\x{41}-\x{1E943}]`:            0,
		`[\x{40}-\x{1E943}]`:            0,
		`[\x{41}-\x{1E942}]`:            0x1E942 - 0x41 + 1,
		`[\x{42}-\x{1E943}]`:            0x1E943 - 0x42 + 1,
		`[\x{41}]`:                      1,
		`[\x{40}]`:                      0,
		`[\x{1E943}]`:                   1,
		`[\x{1E944}]`:                   0,
		`\x41\101\pL\p{Greek}\b\d-1`:    6,
	} {
		if got := rangeWidth(pattern); got != want {
			t.Errorf("rangeWidth(%s) = %d; want %d", pattern, got, want)
		}
	}
	for _, pattern := range []string{`[а-яё]+\.рф$`, `^[\x{4E00}-\x{9FFF}]+\.cn$`, `^xn--[a-z0-9-]+\.[a-z]{2,}$`} {
		if _, err := Compile(pattern, false); err != nil {
			t.Errorf("Compile(%s) = %v; want a realistic class served", pattern, err)
		}
	}
}

// A feed of short rules made of wide ranges costs little to judge: each is refused before it is parsed. Without the bound,
// each range costs milliseconds to parse, and the feed below seconds.
func TestAFeedOfWideRangeRulesIsJudgedQuickly(t *testing.T) {
	rule := strings.Repeat("["+foldSpanRange+"]", 17)
	start := time.Now()
	for i := range 100 {
		if _, err := Compile(fmt.Sprintf("%s%d", rule, i), false); err == nil {
			t.Fatalf("Compile(rule %d of 17 fold-span ranges) served it; want it refused", i)
		}
	}
	if spent := time.Since(start); spent > 500*time.Millisecond {
		t.Errorf("judging 100 rules of 17 fold-span ranges took %v; want under 500ms", spent)
	}
}

// Outside a class, RE2 folds each literal rune: an alternation of single runes is merged into a class folded rune by rune,
// and a literal repeated no times is parsed whole before it simplifies away. Both compile to almost nothing. A literal
// letter counts three times, as its parse costs about three times a range's rune: within the length cap, letters alone
// stay under the width cap (16,384 of them weigh 49,152), and the weight is what keeps a rule of a range near the width
// cap and an alternation of letters to the length cap from costing both. A range of 62,536 runes and 1,000 letters are
// served at the cap; one letter more is refused, for its size, before parsing, with a refusal that says letters count.
func TestLiteralRunesCountTowardTheRangeWidth(t *testing.T) {
	const letters = 1000
	class := fmt.Sprintf(`[\x{42}-\x{%X}]`, 0x42+REGEX_MAX_RANGE_WIDTH-3*letters-1)
	at := "(?:" + class + "|" + strings.Repeat("a|", letters-1) + "a)"
	if got := rangeWidth(at); got != REGEX_MAX_RANGE_WIDTH {
		t.Fatalf("rangeWidth(the rule at the cap) = %d; want %d", got, REGEX_MAX_RANGE_WIDTH)
	}
	if _, err := Compile(at, false); err != nil {
		t.Errorf("Compile(a range and %d letters at the cap) = %v; want it served", letters, err)
	}
	for name, pattern := range map[string]string{
		"an alternation of single letters":   "(?:" + class + "|" + strings.Repeat("a|", letters) + "a)",
		"a literal repeated no times":        class + "(?:" + strings.Repeat("a", letters+1) + "){0}",
		"a quoted literal repeated no times": class + `(?:\Q` + strings.Repeat("a", letters+1) + `\E){0}`,
	} {
		_, err := Compile(pattern, false)
		var bound *OverBound
		if !errors.As(err, &bound) || !bound.Program || !strings.Contains(err.Error(), "range") ||
			!strings.Contains(err.Error(), "three times") {
			t.Errorf("Compile(a range and %s) = %v; want it refused for its size before parsing, saying letters count three times", name, err)
		}
	}
	if _, err := Compile(strings.Repeat("a|", 999)+"a", false); err != nil {
		t.Errorf("Compile(an alternation of 1,000 letters) = %v; want it served", err)
	}
}

// The package upgrade's syntax-only check skips a rule over the width cap unparsed, as the decider does not serve it: it
// reports nothing for it, so the upgrade never comments it out.
func TestTheSyntaxCheckSkipsARuleOverTheWidthCap(t *testing.T) {
	var out strings.Builder
	ok, err := CheckSyntax(strings.NewReader(`[\x{42}-\x{10042}]`+"\n"), false, &out)
	if err != nil || !ok || out.Len() != 0 {
		t.Errorf("CheckSyntax(a rule over the width cap) = %v, %v, %q; want it passed over, nothing reported", ok, err, out.String())
	}
}

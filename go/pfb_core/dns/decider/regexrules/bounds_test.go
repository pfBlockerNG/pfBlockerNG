package regexrules

import (
	"fmt"
	"strings"
	"testing"
)

// A refusal quotes at most a short, escaped excerpt of the pattern, whatever RE2 quotes: a feed's pattern can be long and
// hold control characters, and the reason reaches logs, the page and the config.
func TestARefusalQuotesAShortEscapedExcerpt(t *testing.T) {
	pattern := "(" + strings.Repeat("a", 300) + "\x1bTAIL"
	_, err := Compile(pattern, false)
	if err == nil || strings.Contains(err.Error(), "TAIL") || strings.ContainsRune(err.Error(), 0x1b) ||
		!strings.Contains(err.Error(), "missing closing )") || len(err.Error()) > 200 {
		t.Fatalf("Compile = %q; want RE2's reason with a short escaped excerpt", err)
	}
}

// A long literal alternation behind ^, which RE2 matches cheaply, is served: it compiles to well under the program cap.
func TestALongAnchoredAlternationIsServed(t *testing.T) {
	words := make([]string, 120)
	for i := range words {
		words[i] = string(rune('a'+i%26)) + string(rune('a'+i/26)) + "q" + string(rune('a'+(i*7)%26)) + "z"
	}
	pattern := `^(?:` + strings.Join(words, "|") + `)\.example$`
	if _, err := Compile(pattern, false); err != nil {
		t.Fatalf("Compile(%d-character alternation) = %v; want it served", len(pattern), err)
	}
}

// The RAM gate charges a served rule its program's bound and nothing for a rule that is not served: one over a program
// cap or refused by RE2. A host-name rule is charged a few KB.
func TestRetainedBytesFollowsTheCompiledProgram(t *testing.T) {
	for _, pattern := range []string{strings.Repeat(`\pL`, 2000), strings.Repeat("a", 6002), `(?:\w?){1000}(?:\w?){1000}(?:\w?){600}!`, `(?=lookahead)`} {
		if got := RetainedBytes(pattern, false); got != 0 {
			t.Errorf("RetainedBytes(%.20q...) = %d; want 0, as it is not served", pattern, got)
		}
	}
	if got := RetainedBytes(`^(.+\.)?ad[sx]?[0-9]*\.tracker\.example$`, false); got < REGEX_RULE_BASE_BYTES || got > 32<<10 {
		t.Errorf("RetainedBytes(host-name rule) = %d; want at most 32 KiB", got)
	}
}

// A capture group costs the rule more than its instructions: an independent measurement found 2,000 named groups keeping
// about 1.3 times what this host measures, so a capture-heavy rule is charged at least that margin (90 named groups keep the
// rule within the length cap).
func TestRetainedBytesChargesEachCaptureGroup(t *testing.T) {
	var named strings.Builder
	for i := range 90 {
		fmt.Fprintf(&named, "(?P<n%d>x)", i)
	}
	for name, pattern := range map[string]string{"300 groups": strings.Repeat("(x)", 300), "90 named groups": named.String()} {
		if got, heap := RetainedBytes(pattern, false), retainedHeap(t, pattern); got < heap*5/4 {
			t.Errorf("RetainedBytes(%s) = %d; want at least 1.25 times the %d bytes it keeps", name, got, heap)
		}
	}
}

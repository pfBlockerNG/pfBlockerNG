package regexrules

import (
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

// No bound on a rule's compiled size (owner, 2026-12-02): a long literal alternation behind ^, which RE2 matches cheaply, is
// served however many instructions it compiles to.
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

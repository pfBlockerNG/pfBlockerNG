package regexrules

import (
	"strings"
	"testing"
)

// A pattern whose compiled program is over MaxInstructions is refused: RE2's work on each name grows with the program, and a
// feed is third-party text. Every realistic host-name rule is far below the bound.
func TestAPatternTooLargeToMatchCheaplyIsRefused(t *testing.T) {
	if _, err := Compile(`^[a-z0-9-]{1,63}\.tracker\.(com|net|org)$`, false); err != nil {
		t.Fatalf("a realistic rule = %v", err)
	}
	_, err := Compile(`(a|b|c|d){1,1000}`, false)
	if err == nil || !strings.Contains(err.Error(), "compiles to 4001 instructions, over the 2000 a rule may use") {
		t.Fatalf("Compile((a|b|c|d){1,1000}) = %v; want it refused for its size", err)
	}
}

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

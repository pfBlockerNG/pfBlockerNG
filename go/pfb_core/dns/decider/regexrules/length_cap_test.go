package regexrules

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// refusedForLength reports whether err refuses a rule for its size, naming its length in bytes and not its ranges.
func refusedForLength(err error) bool {
	var over *OverBound
	return errors.As(err, &over) && over.Program && strings.Contains(err.Error(), "byte") &&
		!strings.Contains(err.Error(), "case-fold")
}

// Every rule is bounded by its length, in bytes, before anything else reads it: RE2's parse of a rule costs time in its
// length whatever it compiles to (a group repeated no times, an alternation of single characters), so the length is what
// bounds the parse of every rule. The cap is 16,384 bytes. The longest regex rule in the 193 feeds of the catalog and the
// common ad-block lists measured 14,021 bytes (a lookahead RE2 does not support), and the longest RE2 accepts 268 bytes.
// A rule at the cap is served; one byte more is refused, for its size.
func TestARuleIsBoundedByItsLengthBeforeParsing(t *testing.T) {
	if REGEX_MAX_PATTERN_BYTES != 16_384 {
		t.Fatalf("REGEX_MAX_PATTERN_BYTES = %d; want 16,384", REGEX_MAX_PATTERN_BYTES)
	}
	atCap := "(?:" + strings.Repeat("0", REGEX_MAX_PATTERN_BYTES-7) + "){0}"
	if len(atCap) != REGEX_MAX_PATTERN_BYTES {
		t.Fatalf("the rule at the cap is %d bytes; want %d", len(atCap), REGEX_MAX_PATTERN_BYTES)
	}
	if _, err := Compile(atCap, false); err != nil {
		t.Errorf("Compile(a rule of 16,384 bytes) = %v; want it served", err)
	}
	overCap := "(?:" + strings.Repeat("0", REGEX_MAX_PATTERN_BYTES-6) + "){0}"
	if _, err := Compile(overCap, false); !refusedForLength(err) {
		t.Errorf("Compile(a rule of 16,385 bytes) = %v; want it refused for its size, naming its length in bytes", err)
	}
}

// The length is counted in bytes, not in characters: a rule of 8,188 two-byte letters is at the cap in 8,196 characters,
// and one digit more is over it.
func TestTheLengthIsCountedInBytes(t *testing.T) {
	atCap := "(?:" + strings.Repeat("ж", 8188) + "0){0}"
	if len(atCap) != REGEX_MAX_PATTERN_BYTES {
		t.Fatalf("the rule at the cap is %d bytes; want %d", len(atCap), REGEX_MAX_PATTERN_BYTES)
	}
	if _, err := Compile(atCap, false); err != nil {
		t.Errorf("Compile(a rule of 8,188 two-byte letters, 16,384 bytes) = %v; want it served at the cap", err)
	}
	overCap := "(?:" + strings.Repeat("ж", 8188) + "00){0}"
	if _, err := Compile(overCap, false); !refusedForLength(err) {
		t.Errorf("Compile(a rule of 8,188 two-byte letters, 16,385 bytes) = %v; want it refused for its length in bytes", err)
	}
}

// The length is checked first: a rule over it is refused for its length whatever else it holds, and is not read further.
func TestTheLengthIsCheckedBeforeTheOtherCaps(t *testing.T) {
	pattern := strings.Repeat(`\pL`, 40) + "[" + foldSpanRange + "]" + strings.Repeat("0", REGEX_MAX_PATTERN_BYTES)
	if _, err := Compile(pattern, false); !refusedForLength(err) {
		t.Errorf("Compile(a rule over the length cap and the other caps) = %v; want it refused for its length", err)
	}
}

// A feed of long rules costs little to judge: each is refused before it is parsed. Without the bound, each rule of a
// megabyte costs tens of milliseconds to parse, and the feed below seconds.
func TestAFeedOfLongRulesIsJudgedQuickly(t *testing.T) {
	body := strings.Repeat("0", 1<<20)
	start := time.Now()
	for i := range 100 {
		if _, err := Compile(fmt.Sprintf("(?:%d%s){0}", i, body), false); !refusedForLength(err) {
			t.Fatalf("Compile(rule %d of a megabyte) = %v; want it refused for its length", i, err)
		}
	}
	if spent := time.Since(start); spent > 200*time.Millisecond {
		t.Errorf("judging 100 rules of a megabyte took %v; want under 200ms", spent)
	}
}

// The package upgrade's syntax-only check skips a rule over the length cap unparsed, as the decider does not serve it: it
// reports nothing for it, so the upgrade never comments it out.
func TestTheSyntaxCheckSkipsARuleOverTheLengthCap(t *testing.T) {
	var out strings.Builder
	ok, err := CheckSyntax(strings.NewReader("("+strings.Repeat("0", REGEX_MAX_PATTERN_BYTES)+"\n"), false, &out)
	if err != nil || !ok || out.Len() != 0 {
		t.Errorf("CheckSyntax(a rule over the length cap) = %v, %v, %q; want it passed over, nothing reported", ok, err, out.String())
	}
}

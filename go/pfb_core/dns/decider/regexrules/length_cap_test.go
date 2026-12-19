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
// length whatever it compiles to, so the length is what bounds the parse of every rule. The cap is 1,024 bytes, about four
// times the longest regex rule RE2 accepts in the 193 feeds of the catalog and the common ad-block lists (268 bytes; the
// longest of any kind, 14,021 bytes, is a lookahead RE2 does not support). A rule at the cap is served; one byte more is
// refused, for its size.
func TestARuleIsBoundedByItsLengthBeforeParsing(t *testing.T) {
	if REGEX_MAX_PATTERN_BYTES != 1_024 {
		t.Fatalf("REGEX_MAX_PATTERN_BYTES = %d; want 1,024", REGEX_MAX_PATTERN_BYTES)
	}
	atCap := "(?:" + strings.Repeat("0", REGEX_MAX_PATTERN_BYTES-7) + "){0}"
	if len(atCap) != REGEX_MAX_PATTERN_BYTES {
		t.Fatalf("the rule at the cap is %d bytes; want %d", len(atCap), REGEX_MAX_PATTERN_BYTES)
	}
	if _, err := Compile(atCap, false); err != nil {
		t.Errorf("Compile(a rule of 1,024 bytes) = %v; want it served", err)
	}
	overCap := "(?:" + strings.Repeat("0", REGEX_MAX_PATTERN_BYTES-6) + "){0}"
	if _, err := Compile(overCap, false); !refusedForLength(err) {
		t.Errorf("Compile(a rule of 1,025 bytes) = %v; want it refused for its size, naming its length in bytes", err)
	}
}

// The length is counted in bytes, not in characters: a rule of 508 two-byte letters is at the cap in 516 characters, and
// one digit more is over it.
func TestTheLengthIsCountedInBytes(t *testing.T) {
	atCap := "(?:" + strings.Repeat("ж", 508) + "0){0}"
	if len(atCap) != REGEX_MAX_PATTERN_BYTES {
		t.Fatalf("the rule at the cap is %d bytes; want %d", len(atCap), REGEX_MAX_PATTERN_BYTES)
	}
	if _, err := Compile(atCap, false); err != nil {
		t.Errorf("Compile(a rule of 508 two-byte letters, 1,024 bytes) = %v; want it served at the cap", err)
	}
	overCap := "(?:" + strings.Repeat("ж", 508) + "00){0}"
	if _, err := Compile(overCap, false); !refusedForLength(err) {
		t.Errorf("Compile(a rule of 508 two-byte letters, 1,025 bytes) = %v; want it refused for its length in bytes", err)
	}
}

// The length is checked first: a rule over it is refused for its length whatever else it holds, and is not read further.
func TestTheLengthIsCheckedBeforeTheOtherCaps(t *testing.T) {
	pattern := strings.Repeat(`\pL`, 5) + "[" + foldSpanRange + "]" + strings.Repeat("0", REGEX_MAX_PATTERN_BYTES)
	if _, err := Compile(pattern, false); !refusedForLength(err) {
		t.Errorf("Compile(a rule over the length cap and the other caps) = %v; want it refused for its length", err)
	}
}

// A feed of long rules costs little to judge: each is refused before it is parsed. Without the bound, each rule of a
// megabyte costs tens of milliseconds to parse, and the feed below seconds. The rules are written before the clock starts,
// so that only the judging is timed.
func TestAFeedOfLongRulesIsJudgedQuickly(t *testing.T) {
	body := strings.Repeat("0", 1<<20)
	rules := make([]string, 100)
	for i := range rules {
		rules[i] = fmt.Sprintf("(?:%d%s){0}", i, body)
	}
	start := time.Now()
	for i, rule := range rules {
		if _, err := Compile(rule, false); !refusedForLength(err) {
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

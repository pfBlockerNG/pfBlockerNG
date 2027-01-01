package decider

import (
	"fmt"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/regexrules"
)

// atCapRegexInner(i) is a served rule of exactly REGEX_MAX_PATTERN_BYTES bytes, heavy like heavyRegexInner.
func atCapRegexInner(i int) string {
	head, tail := `^xn--[\pL\pN-]+\.(?:[\pL]{2,})\.`, fmt.Sprintf(`%02d$`, i)
	return head + strings.Repeat("a", regexrules.REGEX_MAX_PATTERN_BYTES-len(head)-len(tail)) + tail
}

// The RAM gate charges a rule of a Custom Source its pattern as written, without the flags a served rule is compiled with: a rule
// right at the length cap is charged its program, as the build serves it, not refused as over the cap.
func TestTheRAMGateChargesARuleOfACustomSourceAtTheLengthCapItsProgram(t *testing.T) {
	var rules []string
	for i := range heavyRegexCount {
		rule := atCapRegexInner(i)
		if _, err := regexrules.Compile(rule, false); err != nil || len(rule) != regexrules.REGEX_MAX_PATTERN_BYTES {
			t.Fatalf("rule %d: %d bytes, Compile = %v; want a served rule at the cap", i, len(rule), err)
		}
		rules = append(rules, rule)
	}
	if err := writeWithRAM(t, sourceSet(rules...), regexGateRAM); !isRAMRefusal(err) {
		t.Errorf("WriteSnapshot with %d heavy rules at the length cap in a Custom Source on %d MiB = %v; want the RAM gate's refusal",
			heavyRegexCount, regexGateRAM>>20, err)
	}
}

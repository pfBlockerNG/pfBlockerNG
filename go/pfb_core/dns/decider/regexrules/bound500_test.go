package regexrules

import (
	"strings"
	"testing"
)

// The bound is 500 instructions (owner, 2026-12-02): a hostile rule then costs about a millisecond per name at most, as the
// retired gate allowed, and every realistic host-name rule fits with room to spare.
func TestTheProgramBoundIs500Instructions(t *testing.T) {
	if _, err := Compile(`^[a-z0-9-]{1,63}\.[a-z0-9-]{1,63}\.tracker\.(com|net|org)$`, false); err != nil {
		t.Fatalf("a realistic two-label rule = %v", err)
	}
	_, err := Compile(`x{0,300}y`, false)
	if err == nil || !strings.Contains(err.Error(), "compiles to 603 instructions, over the 500 a rule may use") {
		t.Fatalf("Compile(x{0,300}y) = %v; want it refused at 500", err)
	}
}

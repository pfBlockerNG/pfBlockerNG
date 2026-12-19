package regexrules

import (
	"errors"
	"strings"
	"testing"
)

// A \x escape holds hex digits only: RE2 refuses a signed one, so the width scan does not read it as a range endpoint. Such
// a rule is refused for what RE2 says of it, and the syntax check of the package upgrade reports it; the same range
// unsigned is still refused for its width, unparsed.
func TestASignedHexEscapeIsNoRangeEndpoint(t *testing.T) {
	for _, pattern := range []string{`[\x{+42}-\x{1000}]`, `[\x{42}-\x{+1000}]`, `[\x+4-\x{1000}]`} {
		_, err := Measure(pattern, false)
		var over *OverBound
		if err == nil || errors.As(err, &over) || !strings.Contains(err.Error(), "invalid escape") {
			t.Errorf("Measure(%s) = %v; want RE2's refusal of the escape, not a cap", pattern, err)
		}
		var out strings.Builder
		if ok, err := CheckSyntax(strings.NewReader(pattern+"\n"), false, &out); ok || err != nil ||
			!strings.Contains(out.String(), "invalid escape") {
			t.Errorf("CheckSyntax(%s) = %v, %v, %q; want the escape reported", pattern, ok, err, out.String())
		}
	}
	_, err := Measure(`[\x{42}-\x{1000}]`, false)
	var over *OverBound
	if !errors.As(err, &over) || !strings.Contains(err.Error(), "to case-fold") {
		t.Errorf(`Measure([\x{42}-\x{1000}]) = %v; want the width cap`, err)
	}
}

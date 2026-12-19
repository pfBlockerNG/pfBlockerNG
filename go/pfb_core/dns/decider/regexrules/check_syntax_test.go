package regexrules

import (
	"bytes"
	"strings"
	"testing"
)

// The syntax-only check (the package upgrade's) reports what RE2 refuses and the opt-in length cap, never a rule for the size
// of its program.
func TestCheckSyntaxReportsNoRuleForItsSize(t *testing.T) {
	var list strings.Builder
	list.WriteString("(?=x)y\n")
	for range 12 {
		list.WriteString(literalOfInsts(t, 5000) + "\n")
	}
	list.WriteString(strings.Repeat("a", 6000) + "b\n")
	var out bytes.Buffer
	ok, err := CheckSyntax(strings.NewReader(list.String()), false, &out)
	if err != nil || ok || !strings.HasPrefix(out.String(), "line 1: ") || strings.Count(out.String(), "\n") != 1 {
		t.Errorf("CheckSyntax = %v, %v, %q; want only line 1 (RE2 refuses it) reported", ok, err, out.String())
	}
	out.Reset()
	ok, err = CheckSyntax(strings.NewReader("^ads\\.example$\n"+strings.Repeat("a", 201)+"\n"), true, &out)
	if err != nil || ok || !strings.HasPrefix(out.String(), "line 2: ") || !strings.Contains(out.String(), "length cap") {
		t.Errorf("CheckSyntax with the length cap = %v, %v, %q; want line 2 over the length cap", ok, err, out.String())
	}
	out.Reset()
	if ok, err := Check(strings.NewReader(list.String()), false, &out); err != nil || ok || strings.Count(out.String(), "\n") != 2 ||
		!strings.Contains(out.String(), "line 14: ") {
		t.Errorf("Check = %v, %v, %q; want line 1 and the rule over the program cap (line 14) reported", ok, err, out.String())
	}
}

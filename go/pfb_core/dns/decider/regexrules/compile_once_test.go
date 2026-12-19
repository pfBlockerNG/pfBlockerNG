package regexrules

import (
	"io"
	"regexp"
	"strings"
	"testing"
)

// countCompiles counts the RE2 compiles of the test, restoring the compile when it ends.
func countCompiles(t *testing.T) *int {
	t.Helper()
	n, real := 0, compileRE2
	compileRE2 = func(expr string) (*regexp.Regexp, error) {
		n++
		return real(expr)
	}
	t.Cleanup(func() { compileRE2 = real })
	return &n
}

// A served rule is compiled by RE2 once: the program built to measure its one-pass copy is the one served. An anchored rule,
// an unanchored one and a looped one each cost one compile, and the save-time check of three rules three.
func TestARuleIsCompiledOnceToMeasureAndServe(t *testing.T) {
	for _, pattern := range []string{`^ads[0-9]+\.example$`, `ads[0-9]+\.example`, `^(?:(?:([\pN\p{Han}])(?:b)*?)?)+$`} {
		n := countCompiles(t)
		if _, err := Compile(pattern, false); err != nil {
			t.Fatalf("Compile(%s) = %v", pattern, err)
		}
		if *n != 1 {
			t.Errorf("Compile(%s) compiled it %d times; want once", pattern, *n)
		}
	}
	n := countCompiles(t)
	if ok, err := Check(strings.NewReader("^a[0-9]\\.example$\n^b[0-9]\\.example$\n^c[0-9]\\.example$\n"), false, io.Discard); !ok || err != nil {
		t.Fatalf("Check = %v, %v", ok, err)
	}
	if *n != 3 {
		t.Errorf("Check(3 rules) compiled %d times; want once each", *n)
	}
}

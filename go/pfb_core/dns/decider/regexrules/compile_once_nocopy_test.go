package regexrules

import "testing"

// An anchored rule RE2 makes no one-pass copy of (its branches' first classes share the rune b) is compiled once too: the
// program built to look for the copy is the one served.
func TestARuleWithNoOnePassCopyIsCompiledOnce(t *testing.T) {
	pattern := `^(?:[ab]x|[bc]y)[0-9]\.example$`
	if built, _ := builtOnePass(pattern, -1); built != 0 {
		t.Fatalf("RE2 built a one-pass copy of %d entries for %s; want none", built, pattern)
	}
	n := countCompiles(t)
	if _, err := Compile(pattern, false); err != nil {
		t.Fatal(err)
	}
	if *n != 1 {
		t.Errorf("Compile(%s) compiled it %d times; want once", pattern, *n)
	}
}

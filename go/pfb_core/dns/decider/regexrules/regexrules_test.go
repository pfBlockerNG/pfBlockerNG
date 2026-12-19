// The log excerpt and the pattern/description splitter (ported from the Python suites when the decider moved to Go),
// and Compile and Check, which serve a pattern when RE2 compiles it (#4322).

package regexrules

import (
	"bytes"
	"strconv"
	"strings"
	"testing"
)

func rep(s string, n int) string { return strings.Repeat(s, n) }

func brief(pattern string) string {
	runes := []rune(pattern)
	if len(runes) <= 40 {
		return strconv.QuoteToASCII(pattern)
	}
	return strconv.QuoteToASCII(string(runes[:40])) + " ... (" + strconv.Itoa(len(runes)) + " chars)"
}

func TestExcerptIsAShortEscapedPrefixWithTheFullLength(t *testing.T) {
	for _, row := range []struct{ pattern, want string }{
		{"abc", "'abc'"},
		{rep("a", 32), "'" + rep("a", 32) + "'"},
		{rep("a", 33), "'" + rep("a", 32) + "' ... (33 chars)"},
		{rep("a", 300), "'" + rep("a", 32) + "' ... (300 chars)"},
		{"a\nb\x00c\x1b", `'a\nb\x00c\x1b'`},
		{rep("é", 40), "'" + rep(`\xe9`, 32) + "' ... (40 chars)"},
		{"\u2028\U0001f600", `'\u2028\U0001f600'`},
		{"a'b", `"a'b"`},
	} {
		if got := Excerpt(row.pattern); got != row.want {
			t.Errorf("Excerpt(%s) = %s, want %s", brief(row.pattern), got, row.want)
		}
	}
}

// RE2 serves what it compiles: patterns Python's re took a backtracking-cost gate to admit, and long ones, are served;
// what RE2 does not support is refused with RE2's own reason.
func TestCompileServesWhatRE2Compiles(t *testing.T) {
	for _, pattern := range []string{`^ads\.example$`, `(a|aa)+b`, `^(a+)+[a-z]{1,63}x`, rep("a", 250), `\d+\.tracker\.`} {
		if _, err := Compile(pattern, false); err != nil {
			t.Errorf("Compile(%s) = %v; want it served", brief(pattern), err)
		}
	}
	for pattern, reason := range map[string]string{
		"":             "empty pattern",
		`^(?=ads)ads$`: "RE2 refuses it: error parsing regexp: invalid or unsupported Perl syntax: `(?=`",
		`(a)\1`:        "RE2 refuses it: error parsing regexp: invalid escape sequence: `\\1`",
		`ads[`:         "RE2 refuses it: error parsing regexp: missing closing ]: `[`",
	} {
		if _, err := Compile(pattern, false); err == nil || err.Error() != reason {
			t.Errorf("Compile(%s) = %v; want %q", brief(pattern), err, reason)
		}
	}
}

// Case folds: the decider matches names case-insensitively.
func TestCompileMatchesWithoutRegardToCase(t *testing.T) {
	re, err := Compile(`^ADS\.example$`, false)
	if err != nil || !re.MatchString("ads.EXAMPLE") {
		t.Fatalf("Compile = %v, %v; want a case-insensitive match", re, err)
	}
}

// The opt-in cap refuses a pattern over 200 characters, counted as characters, and only while it is on.
func TestTheLengthCapRefusesOnlyWhileOn(t *testing.T) {
	long := rep("é", 201)
	if _, err := Compile(long, false); err != nil {
		t.Fatalf("uncapped: %v", err)
	}
	if _, err := Compile(rep("é", 200), true); err != nil {
		t.Fatalf("200 characters capped: %v", err)
	}
	if _, err := Compile(long, true); err == nil || !strings.Contains(err.Error(), "200-character length cap") {
		t.Fatalf("201 characters capped = %v; want the cap named", err)
	}
}

// Check reports each pattern Compile refuses with its line number, skips comments, blank lines and descriptions, and
// says whether every pattern is served.
func TestCheckReportsEachRefusedLine(t *testing.T) {
	list := "# a comment\n\n^ads\\.example$ # Ads\n^(?=x)y$ # lookahead\r\n  \n" + rep("a", 201) + "\nescaped\\#hash$\n"
	var out bytes.Buffer
	ok, err := Check(strings.NewReader(list), true, &out)
	if err != nil || ok {
		t.Fatalf("Check = %v, %v; want a refusal", ok, err)
	}
	want := "line 4: '^(?=x)y$': RE2 refuses it: error parsing regexp: invalid or unsupported Perl syntax: `(?=`\n" +
		"line 6: '" + rep("a", 32) + "' ... (201 chars): over the 200-character length cap (\"Limit regex length to 200 characters\")\n"
	if out.String() != want {
		t.Fatalf("Check wrote\n%s\nwant\n%s", out.String(), want)
	}
	out.Reset()
	if ok, err := Check(strings.NewReader("^ads\\.example$\n"), false, &out); !ok || err != nil || out.Len() != 0 {
		t.Fatalf("Check of a served list = %v, %v, %q; want ok and nothing written", ok, err, out.String())
	}
}

func TestSplitRegexLine(t *testing.T) {
	label := func(s string) *string { return &s }
	for _, row := range []struct {
		name, line, pattern string
		label               *string
	}{
		{"no marker", `^ads\.example\.com$`, `^ads\.example\.com$`, nil},
		{"description follows the marker", `^ads\.example\.com$#plain`, `^ads\.example\.com$`, label("plain")},
		{"escaped hash stays in the pattern, the bare one is the marker", `^track\.example\.com/\#/ads$#adshash`, `^track\.example\.com/\#/ads$`, label("adshash")},
		{"escaped hash and no description", `^ads\#tag\.example\.com$`, `^ads\#tag\.example\.com$`, nil},
		{"an escaped backslash does not escape the hash after it", `^ads\\#evenrun`, `^ads\\`, label("evenrun")},
		{"three backslashes escape it", `a\\\#b#d`, `a\\\#b`, label("d")},
		{"four backslashes do not", `a\\\\#d`, `a\\\\`, label("d")},
		{"a leading escaped hash is a pattern", `\#foo`, `\#foo`, nil},
		{"a leading bare hash is an empty pattern with a description", `# note`, ``, label(" note")},
		{"an empty description is not no description", `pattern#`, `pattern`, label("")},
		{"only the first marker splits", `a#b#c`, `a`, label("b#c")},
		{"another character resets the backslash run", `a\b#c`, `a\b`, label("c")},
		{"a backslash run reset by a non-ASCII character", `\é#c`, `\é`, label("c")},
		{"empty line", ``, ``, nil},
	} {
		pattern, got := SplitRegexLine(row.line)
		if pattern != row.pattern || (got == nil) != (row.label == nil) || (got != nil && *got != *row.label) {
			t.Errorf("%s: SplitRegexLine(%q) = (%q, %v), want (%q, %v)", row.name, row.line, pattern, got, row.pattern, row.label)
		}
	}
}

// A served rule's '.' matches every octet a name can carry, a newline included: a name label may hold any octet, and a rule
// whose '.' stopped at a newline would not match such a name. The rule stays case-insensitive.
func TestCompiledRuleDotMatchesANewlineInAName(t *testing.T) {
	re, err := Compile(`^(.+\.)?tracker\.example$`, false)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	for _, name := range []string{"x\n.tracker.example", "a\nb.tracker.example", "x.TRACKER.example"} {
		if !re.MatchString(name) {
			t.Errorf("rule %s does not match %q; want a match", re, name)
		}
	}
	if re.MatchString("tracker.example.net") {
		t.Errorf("rule %s matches tracker.example.net; want no match (anchors unchanged)", re)
	}
}

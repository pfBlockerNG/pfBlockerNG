package regexrules

import "testing"

// A served rule is compiled as (?is): case-insensitive, its '.' crossing a newline. Compile serves the program its measure
// compiled for an anchored rule, and compiles any other itself: both are the same program text, and both cross newlines.
func TestEveryServedRuleIsCompiledCaseInsensitiveCrossingNewlines(t *testing.T) {
	names := []string{"ad\nx.example", "AD\nX.EXAMPLE", "adyx.example"}
	for _, pattern := range []string{`^ad.x\.example$`, `ad.x\.example`, `^ad.x\.(?:[\pL]{2,})$`} {
		re, err := Compile(pattern, false)
		if err != nil {
			t.Fatalf("Compile(%s) = %v", pattern, err)
		}
		if re.String() != "(?is)"+pattern {
			t.Errorf("Compile(%s) serves %s; want (?is)%s", pattern, re, pattern)
		}
		for _, name := range names {
			if !re.MatchString(name) {
				t.Errorf("Compile(%s) does not match %q; want a match", pattern, name)
			}
		}
	}
}

// A rule is measured as the program it is served: under (?is) a '.' is one range of every rune, where without the s flag
// it is two (every rune but the newline), so a measure without the flag would charge a rule of many dots a program it is
// not served.
func TestARuleIsMeasuredAsTheProgramItIsServed(t *testing.T) {
	for _, pattern := range []string{`a.b`, `^.{40}$`, `^(?:.{1,9}\.){8}$`, `^(?:a.|b.|c.){50}$`} {
		p, err := Measure(pattern, false)
		if err != nil {
			t.Fatalf("Measure(%s) = %v", pattern, err)
		}
		if want := rangeEntries(t, pattern); p.Ranges != want {
			t.Errorf("Measure(%s).Ranges = %d; want %d, the entries of its (?is) program", pattern, p.Ranges, want)
		}
	}
}

package main

import (
	"bytes"
	"strings"
	"testing"
)

// --check-regex (#4322): the DNSBL page's save-time check answers as the decider serves, one line per refused pattern,
// and its exit status says whether the list is served whole.
func TestCheckRegexReportsWhatTheDeciderWouldNotServe(t *testing.T) {
	for _, tc := range []struct {
		name, list string
		capped     bool
		code       int
		out        string
	}{
		{"served", "^ads\\.example$ # Ads\n(a+)+b\n", false, 0, ""},
		{"refused by RE2", "ok\n^(?=x)y$\n", false, 1, "line 2: '^(?=x)y$': RE2 refuses it: error parsing regexp: invalid or unsupported Perl syntax: `(?=`\n"},
		{"over the cap only while on", strings.Repeat("a", 201) + "\n", true, 1, "line 1: '" + strings.Repeat("a", 32) + "' ... (201 chars): over the 200-character length cap (\"Limit regex length to 200 characters\")\n"},
		{"the cap off", strings.Repeat("a", 201) + "\n", false, 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			if code := checkRegexList(strings.NewReader(tc.list), tc.capped, &stderr); code != tc.code || stderr.String() != tc.out {
				t.Errorf("checkRegexList = %d, %q; want %d, %q", code, stderr.String(), tc.code, tc.out)
			}
		})
	}
}

// A usage error is 2, as for every other mode.
func TestCheckRegexTakesNoArguments(t *testing.T) {
	var stderr bytes.Buffer
	if code := run(t.Context(), []string{"--check-regex", "extra"}, &stderr); code != 2 || !strings.Contains(stderr.String(), "pfb-core --check-regex [--regex-cap]") {
		t.Errorf("run = %d, %q; want 2 and the usage", code, stderr.String())
	}
}

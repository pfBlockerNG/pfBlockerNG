package main

import (
	"bytes"
	"os"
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
			if code := checkRegexList(strings.NewReader(tc.list), tc.capped, false, &stderr); code != tc.code || stderr.String() != tc.out {
				t.Errorf("checkRegexList = %d, %q; want %d, %q", code, stderr.String(), tc.code, tc.out)
			}
		})
	}
}

// A usage error is 2, as for every other mode: an argument, another mode's flag, or --regex-cap alone.
func TestCheckRegexTakesNoArgumentsAndNoOtherModesFlags(t *testing.T) {
	for _, args := range [][]string{{"--check-regex", "extra"}, {"--check-regex", "--socket", "/x/api.sock", "--state-dir", "/x"},
		{"--regex-cap"}} {
		var stderr bytes.Buffer
		if code := run(t.Context(), args, &stderr); code != 2 || !strings.Contains(stderr.String(), "--check-regex") {
			t.Errorf("run(%q) = %d, %q; want 2 and the usage", args, code, stderr.String())
		}
	}
}

// The real mode reads the list on stdin and honours --regex-cap: a 201-character pattern is served without it, refused with it.
func TestCheckRegexHonoursTheCapThroughItsFlags(t *testing.T) {
	for _, tc := range []struct {
		args []string
		code int
	}{{[]string{"--check-regex"}, 0}, {[]string{"--check-regex", "--regex-cap"}, 1}} {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.WriteString(strings.Repeat("a", 201) + "\n"); err != nil {
			t.Fatal(err)
		}
		w.Close()
		saved := os.Stdin
		os.Stdin = r
		var stderr bytes.Buffer
		code := run(t.Context(), tc.args, &stderr)
		os.Stdin = saved
		r.Close()
		if code != tc.code {
			t.Errorf("run(%q) = %d, %q; want %d", tc.args, code, stderr.String(), tc.code)
		}
	}
}

// --syntax-only (the package upgrade's check) reports what RE2 refuses, never a rule for the size of its program: a rule
// over the program cap is served by the check with it and refused by the one without.
func TestCheckRegexSyntaxOnlyReportsNoRuleForItsSize(t *testing.T) {
	for _, tc := range []struct {
		args []string
		code int
	}{{[]string{"--check-regex"}, 1}, {[]string{"--check-regex", "--syntax-only"}, 0}} {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.WriteString(strings.Repeat("a", 6000) + "\n"); err != nil {
			t.Fatal(err)
		}
		w.Close()
		saved := os.Stdin
		os.Stdin = r
		var stderr bytes.Buffer
		code := run(t.Context(), tc.args, &stderr)
		os.Stdin = saved
		r.Close()
		if code != tc.code {
			t.Errorf("run(%q) = %d, %q; want %d", tc.args, code, stderr.String(), tc.code)
		}
	}
	var stderr bytes.Buffer
	if code := run(t.Context(), []string{"--syntax-only"}, &stderr); code != 2 || !strings.Contains(stderr.String(), "--check-regex") {
		t.Errorf("run(--syntax-only) = %d, %q; want 2 and the usage, as it needs --check-regex", code, stderr.String())
	}
}

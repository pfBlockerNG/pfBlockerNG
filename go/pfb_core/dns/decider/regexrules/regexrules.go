// Package regexrules decides whether a DNSBL regex pattern is served, for the decider when it builds and for the save-time
// check (pfb-core --check-regex): a pattern is served when RE2 compiles it, case-insensitively (#4322). RE2 matches in
// time linear in the name (no backtracking); a rule's cost also grows with its compiled size, which the per-match timer
// logs when it is slow. It also holds the log excerpt and the pattern/description
// line splitter.
package regexrules

import (
	"errors"
	"fmt"
	"io"
	"regexp"
	"regexp/syntax"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/pysem"
)

// REGEX_STATIC_LEN_CAP is the opt-in length cap: with "Limit regex length to 200 characters" on, a longer pattern is not
// served. Length is a convenience cap, not a safety gate.
const REGEX_STATIC_LEN_CAP = 200

const _EXCERPT_CHARS = 32

// Compile is pattern as the decider serves it: compiled by RE2 case-insensitively, with '.' matching a newline (a name label
// may hold any octet), or the reason it is not served (empty, over the length cap while capped is on, or refused by RE2,
// whose message quotes the construct it refuses).
func Compile(pattern string, capped bool) (*regexp.Regexp, error) {
	if pattern == "" {
		return nil, errors.New("empty pattern")
	}
	if capped && utf8.RuneCountInString(pattern) > REGEX_STATIC_LEN_CAP {
		return nil, fmt.Errorf(`over the %d-character length cap ("Limit regex length to 200 characters")`, REGEX_STATIC_LEN_CAP)
	}
	// Parsed alone first, with the flags (?is) sets, so that a refusal quotes the pattern as written
	if _, err := syntax.Parse(pattern, syntax.Perl|syntax.FoldCase|syntax.DotNL); err != nil {
		return nil, refusal(err)
	}
	re, err := regexp.Compile("(?is)" + pattern)
	if err != nil {
		return nil, refusal(err)
	}
	return re, nil
}

// refusal is RE2's reason, its quote of the pattern kept short and printable: a long or non-printable quote becomes Excerpt.
func refusal(err error) error {
	var parse *syntax.Error
	if !errors.As(err, &parse) {
		return fmt.Errorf("RE2 refuses it: %s", Excerpt(err.Error()))
	}
	expr := parse.Expr
	if utf8.RuneCountInString(expr) > _EXCERPT_CHARS || strings.IndexFunc(expr, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		expr = Excerpt(expr)
	}
	return fmt.Errorf("RE2 refuses it: error parsing regexp: %s: `%s`", parse.Code, expr)
}

// Check reads a regex list (the DNSBL page's) and writes `line <n>: <excerpt>: <reason>` to w for each pattern Compile
// does not serve; it reports whether every pattern is served. Blank lines and lines starting with `#` are comments, and
// what follows a pattern's unescaped `#` is its description.
func Check(r io.Reader, capped bool, w io.Writer) (bool, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return false, err
	}
	// Rows end at CRLF, CR or LF (PHP's \R, which the upgrade numbers rows by; the decider splits at CR and LF too)
	text := strings.ReplaceAll(strings.ReplaceAll(string(data), "\r\n", "\n"), "\r", "\n")
	ok := true
	for index, line := range strings.Split(text, "\n") {
		// Trimmed as the decider trims (Python's whitespace, U+001C to U+001F included)
		line = strings.TrimFunc(line, pysem.IsSpace)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		pattern, _ := SplitRegexLine(line)
		if pattern = strings.TrimRightFunc(pattern, pysem.IsSpace); pattern == "" {
			continue
		}
		if _, err := Compile(pattern, capped); err != nil {
			ok = false
			if _, err := fmt.Fprintf(w, "line %d: %s: %v\n", index+1, Excerpt(pattern), err); err != nil {
				return false, err // a partial report must not pass for a complete one
			}
		}
	}
	return ok, nil
}

// Excerpt is pfb_regex_excerpt, the log form of a pattern: ascii() of its first 32 characters, plus its length when
// longer. Keeps feed-supplied text short and free of raw control characters.
func Excerpt(pattern string) string {
	length := utf8.RuneCountInString(pattern)
	head := pattern
	if length > _EXCERPT_CHARS {
		characters := 0
		for index := range pattern {
			if characters == _EXCERPT_CHARS {
				head = pattern[:index]
				break
			}
			characters++
		}
	}
	excerpt := ascii(head)
	if length <= _EXCERPT_CHARS {
		return excerpt
	}
	return fmt.Sprintf("%s ... (%d chars)", excerpt, length)
}

// ascii is Python's ascii(s): repr(s) with every non-ASCII character escaped as \xNN, \uNNNN or \UNNNNNNNN.
func ascii(s string) string {
	var out strings.Builder
	for _, char := range pysem.Repr(s) {
		switch {
		case char < 0x80:
			out.WriteRune(char)
		case char < 0x100:
			fmt.Fprintf(&out, `\x%02x`, char)
		case char < 0x10000:
			fmt.Fprintf(&out, `\u%04x`, char)
		default:
			fmt.Fprintf(&out, `\U%08x`, char)
		}
	}
	return out.String()
}

// SplitRegexLine is pfb_split_regex_line: split a regex-list line into (pattern, description) at the first UNESCAPED
// '#'.
//
// issue #1867: a '#' preceded by an ODD number of backslashes is escaped and belongs to the pattern; an EVEN run
// (including none) leaves it as the description marker. The escaped form is returned verbatim -- `\#` is a literal '#'
// to the regex engine already, so no unescaping step is needed.
//
// Returns (line, nil) when the line carries no description marker at all; the caller distinguishes that from an empty
// description ("pattern#").
//
// The PHP twin is pfb_split_regex_line() in pfblockerng_extra.inc and the editor twin is the Pattern/Comment token
// pair in tools/webassets/lezer-pfb-regex-list/src/pfb-regex-list.grammar -- all three implement this one rule.
func SplitRegexLine(line string) (pattern string, label *string) {
	backslashes := 0
	// Bytes, not characters: '\\' and '#' are ASCII, and no byte of a multi-byte UTF-8 sequence is one.
	for index := range len(line) {
		switch line[index] {
		case '\\':
			backslashes++
			continue
		case '#':
			if backslashes%2 == 0 {
				description := line[index+1:]
				return line[:index], &description
			}
		}
		backslashes = 0
	}
	return line, nil
}

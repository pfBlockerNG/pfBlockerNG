package unboundacl

import (
	"net/netip"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
)

// Of Unbound's actions only deny and refuse act: pfB-DNS must never be stricter than Unbound, so every other known action allows.
var aclActions = map[string]platform.ACLAction{
	"deny": platform.Deny, "refuse": platform.Refuse,
	"allow": platform.Allow, "allow_snoop": platform.Allow, "allow_setrd": platform.Allow, "allow_cookie": platform.Allow,
	"deny_non_local": platform.Allow, "refuse_non_local": platform.Allow,
}

// aclWords splits a row as Unbound's lexer does: a word ends at a space, tab, CR or quote; a quoted word, kept with its
// quotes, ends at its closing quote (`"10.0.0.0/8"deny` is two words); a comment starts only where a word would, so a `#`
// inside a word is part of it. ok is false on an unterminated quote, which Unbound refuses, or on non-UTF-8 before the
// comment; the comment is Unbound's to skip.
func aclWords(line string) (words []string, ok bool) {
	rest := line
	for rest != "" && rest[0] != '#' {
		n := unescapedDelimiter(rest, " \t\r\"'")
		switch {
		case n < 0:
			n = len(rest)
		case n == 0 && (rest[0] == '"' || rest[0] == '\''):
			end := unescapedDelimiter(rest[1:], rest[:1])
			if end < 0 {
				return nil, false
			}
			n = end + 2
		case n == 0:
			rest = rest[1:]
			continue
		}
		words, rest = append(words, rest[:n]), rest[n:]
	}
	if !utf8.ValidString(line[:len(line)-len(rest)]) {
		return nil, false
	}
	return words, true
}

// unescapedDelimiter finds the first delimiter outside a backslash escape.
func unescapedDelimiter(text, delimiters string) int {
	for i := 0; i < len(text); i++ {
		switch {
		case text[i] == '\\':
			i++
		case strings.IndexByte(delimiters, text[i]) >= 0:
			return i
		}
	}
	return -1
}

// unquote strips one pair of matching quotes: Unbound's lexer takes a double- or single-quoted word wherever a word goes.
func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

// aclKeys are the keywords a row may start with: access-control (netblock and action), and the four implicit-allow keywords,
// of which the gateway reads only the netblock. Unbound allows an implicit netblock unless an identical access-control row names it.
var aclKeys = map[string]bool{
	"access-control": true, "access-control-view": true, "access-control-tag": true,
	"access-control-tag-action": true, "access-control-tag-data": true,
}

// ruleHead reads a row's keyword and the netblock it names. The keyword ends at its first colon; a netblock written straight
// after that colon is glued to the keyword (`access-control:10.0.0.0/8`), otherwise the netblock is the next word. tail is
// the words after the netblock. ok is false unless the keyword is one of aclKeys.
func ruleHead(words []string) (key, netblock string, tail []string, ok bool) {
	if len(words) == 0 {
		return "", "", nil, false
	}
	key, glued, found := strings.Cut(words[0], ":")
	if !found || !aclKeys[key] {
		return "", "", nil, false
	}
	if glued != "" {
		return key, glued, words[1:], true
	}
	if len(words) < 2 {
		return "", "", nil, false
	}
	return key, words[1], words[2:], true
}

// rowContinues reports whether an ACL row is missing words Unbound would read from the next line.
func rowContinues(line string) bool {
	words, ok := aclWords(line)
	if !ok || len(words) == 0 {
		return false
	}
	key, glued, found := strings.Cut(words[0], ":")
	if !found || !aclKeys[key] {
		return false
	}
	values, required := len(words)-1, 1
	if glued != "" {
		values++
	}
	if key == "access-control" {
		required = 2
	}
	return values < required
}

// parseACLLine accepts `access-control: <netblock> <action>`; a netblock glued to the keyword counts too, as Unbound 1.26.1 reads it.
func parseACLLine(line string) (netip.Prefix, platform.ACLAction, bool) {
	words, ok := aclWords(line)
	if !ok {
		return netip.Prefix{}, "", false
	}
	key, netblock, tail, ok := ruleHead(words)
	if !ok || key != "access-control" || len(tail) != 1 {
		return netip.Prefix{}, "", false
	}
	action, known := aclActions[unquote(tail[0])]
	if !known {
		return netip.Prefix{}, "", false
	}
	prefix, ok := parseNetblock(unquote(netblock))
	return prefix, action, ok
}

// parseImplicitRow reads the netblock of an implicit-allow row.
func parseImplicitRow(line string) (netip.Prefix, bool) {
	words, ok := aclWords(line)
	if !ok {
		return netip.Prefix{}, false
	}
	key, netblock, _, ok := ruleHead(words)
	if !ok || key == "access-control" {
		return netip.Prefix{}, false
	}
	return parseNetblock(unquote(netblock))
}

// parseNetblock masks host bits and turns a bare address into a host prefix; zones are rejected. The length is read as
// Unbound's netblockstrtoaddr() reads it.
func parseNetblock(s string) (netip.Prefix, bool) {
	if addr, length, found := strings.Cut(s, "/"); found {
		a, err := netip.ParseAddr(addr)
		if err != nil || a.Zone() != "" {
			return netip.Prefix{}, false
		}
		bits, ok := atoiLength(length, a.BitLen())
		if !ok {
			return netip.Prefix{}, false
		}
		return netip.PrefixFrom(a, bits).Masked(), true
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, a.BitLen()), true
}

// atoiLength reads a prefix length with atoi(3)'s rules (leading blanks, one sign, digits up to the first non-digit:
// `/08`, `/+8` and `/8x` are 8) and Unbound's checks after it: none over max, none negative, and zero written `0`.
func atoiLength(s string, max int) (int, bool) {
	digits := strings.TrimLeft(s, " \t\n\v\f\r")
	negative := strings.HasPrefix(digits, "-")
	if negative || strings.HasPrefix(digits, "+") {
		digits = digits[1:]
	}
	n := 0
	for i := 0; i < len(digits) && digits[i] >= '0' && digits[i] <= '9'; i++ {
		if n = n*10 + int(digits[i]-'0'); n > max {
			return 0, false
		}
	}
	if (negative && n > 0) || (n == 0 && s != "0") {
		return 0, false
	}
	return n, true
}

// sameFile reports whether b is still the file (inode, mtime, size, mode) a was.
// Mode is included because chmod changes neither mtime nor size.
func sameFile(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.ModTime().Equal(b.ModTime()) && a.Size() == b.Size() && a.Mode() == b.Mode()
}

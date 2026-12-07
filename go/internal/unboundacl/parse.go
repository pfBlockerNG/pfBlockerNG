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

// aclWords splits a row after its comment: Unbound's lexer splits on space and tab only. Only the part before the
// comment must be UTF-8; the comment is Unbound's to skip.
func aclWords(line string) ([]string, bool) {
	line, _, _ = strings.Cut(line, "#")
	if !utf8.ValidString(line) {
		return nil, false
	}
	return strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == '\t' || r == '\r' }), true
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

// parseNetblock masks host bits and turns a bare address into a host prefix; zones are rejected.
func parseNetblock(s string) (netip.Prefix, bool) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err == nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, a.BitLen()), true
}

// sameFile reports whether b is still the file (inode, mtime, size, mode) a was.
// Mode is included because chmod changes neither mtime nor size.
func sameFile(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.ModTime().Equal(b.ModTime()) && a.Size() == b.Size() && a.Mode() == b.Mode()
}

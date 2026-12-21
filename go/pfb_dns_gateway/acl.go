package main

import (
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"
)

// ACLAction is what the gateway does with a client before asking the decider.
type ACLAction int

const (
	ACLForward ACLAction = iota // let Unbound decide (every action but deny/refuse, and a config never loaded yet)
	ACLDrop                     // Unbound `deny`: send nothing
	ACLRefuse                   // Unbound `refuse`, or no row names the client: answer REFUSED
)

func (a ACLAction) String() string {
	switch a {
	case ACLDrop:
		return "drop"
	case ACLRefuse:
		return "refuse"
	}
	return "forward"
}

// Only deny and refuse act; the gateway must never be stricter than Unbound, so any other known action forwards.
var aclActions = map[string]ACLAction{
	"deny": ACLDrop, "refuse": ACLRefuse,
	"allow": ACLForward, "allow_snoop": ACLForward, "allow_setrd": ACLForward, "allow_cookie": ACLForward,
	"deny_non_local": ACLForward, "refuse_non_local": ACLForward,
}

// Unbound inserts these `allow` rows beneath the config's (acl_list_apply_cfg), so a broader deny or
// refuse never reaches localhost; being stricter than that would cut off local clients.
var unboundLocalhost = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}

type aclRules struct {
	entries      int // distinct prefixes read from the config, not counting the localhost defaults
	byPrefix     map[netip.Prefix]ACLAction
	bits4, bits6 []int // distinct prefix lengths present, longest first
}

// aclSnapshot is one load of the config: the rules, and every file and glob they came from.
type aclSnapshot struct {
	deps   aclDeps
	rules  aclRules
	broken bool // no good load yet: Lookup forwards every client

	staged *aclRules // rows read from deps after a change; they serve once a Refresh finds deps unchanged
	opened int       // files staged was read from, for the log
}

// ACL mirrors the client part of Unbound's access-control list: the rows of its config file and of every file the
// config includes, which is where pfSense's access_lists.conf, pfBlockerNG's marked clause and an admin's custom
// options all end up.
type ACL struct {
	path string
	logf func(format string, args ...any)
	mu   sync.Mutex // serialises Refresh
	snap atomic.Pointer[aclSnapshot]

	onServed func() // called after every reload, with no lock of the ACL held
}

// NewACL loads the config at path immediately; one Unbound could not load is logged and forwards everything.
func NewACL(path string, logf func(format string, args ...any)) *ACL {
	a := &ACL{path: path, logf: logf}
	a.Refresh()
	return a
}

// Refresh reloads when any file or glob the rules came from changed (mtime, size, inode, mode, matches, whether a glob
// could be listed) and reports whether it read them or put new rows in force. After the first good load, rows read
// after a change are staged: they go into force on the next Refresh that finds every file and glob unchanged, and the
// last good rules serve whole until then. pfSense saves a file in place (truncate, then write), so a reload that reads
// it mid-write stages a cut copy, and the write itself changes the file before that copy can serve. A writer that
// stalls for more than one tick still has its cut copy served. After every reload that does not only stage rows,
// onServed runs with no lock of the ACL held: that is where open connections a new deny drops are hung up. The poll in
// main calls this once a second.
func (a *ACL) Refresh() (changed bool) {
	a.mu.Lock()
	prev := a.snap.Load()
	var next *aclSnapshot
	switch {
	case prev == nil || prev.deps.changed():
		next = a.load(prev)
	case prev.staged != nil:
		next = &aclSnapshot{deps: prev.deps, rules: *prev.staged}
		a.logf("acl: loaded %d entries from %d files starting at %s", next.rules.entries, prev.opened, a.path)
	default:
		a.mu.Unlock()
		return false
	}
	a.snap.Store(next)
	served := a.onServed
	a.mu.Unlock()
	if served != nil && next.staged == nil { // staging leaves the rows that serve as they were
		served()
	}
	return true
}

// watchServed has served called after every reload that does not only stage rows, until the returned unwatch.
// served runs with no lock of the ACL held.
func (a *ACL) watchServed(served func()) (unwatch func()) {
	a.mu.Lock()
	a.onServed = served
	a.mu.Unlock()
	return func() {
		a.mu.Lock()
		a.onServed = nil
		a.mu.Unlock()
	}
}

// Lookup returns the action of the most specific row matching client, Refuse when none does (Unbound's default);
// safe alongside Refresh.
func (a *ACL) Lookup(client netip.Addr) ACLAction {
	snap := a.snap.Load()
	if !client.IsValid() || snap.broken {
		return ACLForward
	}
	return snap.rules.lookup(client.Unmap()) // Addr.Prefix drops any zone
}

func (r *aclRules) lookup(client netip.Addr) ACLAction {
	bits := r.bits6
	if client.Is4() {
		bits = r.bits4
	}
	for _, b := range bits {
		p, _ := client.Prefix(b)
		if action, ok := r.byPrefix[p]; ok {
			return action
		}
	}
	return ACLRefuse
}

// load never fails. On trouble it logs and returns a snapshot tied to the files it saw, so an unchanged
// failure is not retried (and logged) every tick. After a good load those rules stay; only a failure
// before the first good load forwards every query. A good load after the first stages its rows (see Refresh).
func (a *ACL) load(prev *aclSnapshot) *aclSnapshot {
	w := newConfWalker()
	err := w.file(a.path, 0)
	switch {
	case err != nil && prev != nil && !prev.broken:
		a.logf("acl: %v; keeping the last good rules", err)
		return &aclSnapshot{deps: w.deps, rules: prev.rules}
	case err != nil:
		a.logf("acl: %v; forwarding every query", err)
		return &aclSnapshot{deps: w.deps, broken: true}
	}
	w.allowImplicit()
	rules := newACLRules(w.rows)
	if prev != nil && !prev.broken {
		return &aclSnapshot{deps: w.deps, rules: prev.rules, staged: &rules, opened: w.opened}
	}
	a.logf("acl: loaded %d entries from %d files starting at %s", rules.entries, w.opened, a.path)
	return &aclSnapshot{deps: w.deps, rules: rules}
}

// newACLRules adds Unbound's localhost defaults to rows (of identical prefixes the last row read won, as in Unbound:
// it builds the list by prepending and keeps the first tree insert) and indexes them by prefix length.
func newACLRules(rows map[netip.Prefix]ACLAction) aclRules {
	rules := aclRules{entries: len(rows), byPrefix: rows}
	for _, p := range unboundLocalhost {
		if _, listed := rows[p]; !listed {
			rows[p] = ACLForward
		}
	}
	var has4, has6 [129]bool
	for p := range rows {
		if p.Addr().Is4() {
			has4[p.Bits()] = true
		} else {
			has6[p.Bits()] = true
		}
	}
	for b := 128; b >= 0; b-- {
		if has4[b] {
			rules.bits4 = append(rules.bits4, b)
		}
		if has6[b] {
			rules.bits6 = append(rules.bits6, b)
		}
	}
	return rules
}

// aclWords splits a row as Unbound's lexer does: a word ends at a space, tab, CR or quote; a quoted word, kept with its
// quotes, ends at its closing quote (`"10.0.0.0/8"deny` is two words); a comment starts only where a word would, so a `#`
// inside a word is part of it. ok is false on an unterminated quote, which Unbound refuses, or on non-UTF-8 before the
// comment; the comment is Unbound's to skip.
func aclWords(line string) (words []string, ok bool) {
	rest := line
	for rest != "" && rest[0] != '#' {
		n := strings.IndexAny(rest, " \t\r\"'")
		switch {
		case n < 0:
			n = len(rest)
		case n == 0 && (rest[0] == '"' || rest[0] == '\''):
			end := strings.IndexByte(rest[1:], rest[0])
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
func parseACLLine(line string) (netip.Prefix, ACLAction, bool) {
	words, ok := aclWords(line)
	if !ok {
		return netip.Prefix{}, 0, false
	}
	key, netblock, tail, ok := ruleHead(words)
	if !ok || key != "access-control" || len(tail) != 1 {
		return netip.Prefix{}, 0, false
	}
	action, known := aclActions[unquote(tail[0])]
	if !known {
		return netip.Prefix{}, 0, false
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

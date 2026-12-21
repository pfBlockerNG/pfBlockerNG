package main

import (
	"fmt"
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

	tails map[string]string // per file, the last line no newline ended
	retry bool              // the load waited on such a line: the next Refresh reloads, changed or not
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

// Refresh reloads when any file or glob the rules came from changed (mtime, size, inode, mode, matches, whether a
// glob could be listed) and reports whether it did. After every reload, onServed runs with no lock of the ACL held:
// that is where open connections a new deny drops are hung up. The poll in main calls this.
func (a *ACL) Refresh() (changed bool) {
	a.mu.Lock()
	if prev := a.snap.Load(); prev != nil && !prev.retry && !prev.deps.changed() {
		a.mu.Unlock()
		return false
	}
	a.snap.Store(a.load())
	served := a.onServed
	a.mu.Unlock()
	if served != nil {
		served()
	}
	return true
}

// watchServed has served called after every reload, until the returned unwatch.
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
// before the first good load forwards every query. A load that left out an unterminated last line fails too, and
// is retried on the next tick, which reads that line if it is unchanged.
func (a *ACL) load() *aclSnapshot {
	prev := a.snap.Load()
	var seen map[string]string
	if prev != nil {
		seen = prev.tails
	}
	w := newConfWalker(seen)
	err := w.file(a.path, 0)
	retry := err == nil && len(w.waiting) > 0
	if retry {
		err = fmt.Errorf("%s: no newline ends the last line; it is read on the next reload if unchanged", strings.Join(w.waiting, ", "))
	}
	if err != nil {
		if prev != nil && !prev.broken {
			a.logf("acl: %v; keeping the last good rules", err)
			return &aclSnapshot{deps: w.deps, rules: prev.rules, tails: w.tails, retry: retry}
		}
		a.logf("acl: %v; forwarding every query", err)
		return &aclSnapshot{deps: w.deps, broken: true, tails: w.tails, retry: retry}
	}
	w.allowImplicit()
	rules := newACLRules(w.rows)
	a.logf("acl: loaded %d entries from %d files starting at %s", rules.entries, w.opened, a.path)
	return &aclSnapshot{deps: w.deps, rules: rules, tails: w.tails}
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

// aclWords splits a row after its comment as Unbound's lexer does: a word ends at a space, tab, CR or quote, and a quoted
// word, kept with its quotes, ends at its closing quote (`"10.0.0.0/8"deny` is two words). ok is false on an unterminated
// quote, which Unbound refuses. Only the part before the comment must be UTF-8; the comment is Unbound's to skip.
func aclWords(line string) (words []string, ok bool) {
	line, _, _ = strings.Cut(line, "#")
	if !utf8.ValidString(line) {
		return nil, false
	}
	for line != "" {
		n := strings.IndexAny(line, " \t\r\"'")
		switch {
		case n < 0:
			n = len(line)
		case n == 0 && (line[0] == '"' || line[0] == '\''):
			end := strings.IndexByte(line[1:], line[0])
			if end < 0 {
				return nil, false
			}
			n = end + 2
		case n == 0:
			line = line[1:]
			continue
		}
		words, line = append(words, line[:n]), line[n:]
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

// parseNetblock masks host bits and turns a bare address into a host prefix; zones are rejected. Unbound reads the
// length with atoi(3), so a leading `+` and leading zeros are read too (`/08` is /8); a zero length must be `0`.
func parseNetblock(s string) (netip.Prefix, bool) {
	if addr, bits, found := strings.Cut(s, "/"); found {
		if bits != "0" {
			bits = strings.TrimLeft(strings.TrimPrefix(bits, "+"), "0")
		}
		p, err := netip.ParsePrefix(addr + "/" + bits)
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

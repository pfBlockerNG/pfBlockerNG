package main

import (
	"cmp"
	"io/fs"
	"maps"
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

// aclWaitLog is how many Refreshes, one a second, new rows wait for a file that keeps changing before it is logged, or,
// for a new file without rows, before it is waited for no longer.
const aclWaitLog = 10

// aclSnapshot is one load of the config: the rules, and every file and glob they came from.
type aclSnapshot struct {
	deps   aclDeps
	rules  aclRules
	broken bool // no good load yet: Lookup forwards every client

	held   map[string]bool // files that count (see Refresh) in the rules in force
	known  map[string]bool // files opened before the rows staged next, or now, began to wait
	failed bool            // the config did not load: deps may be incomplete

	// The wait of new rows, ended when they serve or a load fails.
	staged *aclRules // rows read but not yet in force (see Refresh)
	opened int       // files staged was read from, for the log
	waited int       // Refreshes since rows were first staged
}

// ACL mirrors the client part of Unbound's access-control list: the rows of its config file and of every file the
// config includes, which is where pfSense's access_lists.conf, pfBlockerNG's marked clause and an admin's custom
// options all end up.
type ACL struct {
	path string
	logf func(format string, args ...any)
	open func(path string) (fs.File, error)
	mu   sync.Mutex // serialises Refresh
	snap atomic.Pointer[aclSnapshot]

	onServed func() // called when new rows go into force, with no lock of the ACL held
}

// NewACL loads the config at path immediately; one Unbound could not load is logged and forwards everything.
func NewACL(path string, logf func(format string, args ...any)) *ACL {
	a := &ACL{path: path, logf: logf, open: func(path string) (fs.File, error) { return openNoWait(path) }}
	a.Refresh()
	return a
}

// Refresh reloads when any file, glob or `directory:` the rules came from changed (mtime, size, inode, mode, matches,
// whether a glob could be listed or a `directory:` names a directory) and reports whether it read them or put new rows
// in force.
// Rows read after the start are staged and serve once a Refresh finds every file that counts unchanged since the one
// before, so a file pfSense is rewriting in place is not served cut (#5182; docs/misc/dns-gateway-transports.md). The
// main file counts, and a file that holds an access-control, include or directory line, or held one in the rules in
// force or at the Refresh before. Any other (a DHCP lease list) may change every second, but a new one, which may not
// have its first row yet, is waited for as well, for aclWaitLog Refreshes at most. onServed runs, with no lock of the
// ACL held, when new rows go into force; it hangs up connections a new deny drops.
func (a *ACL) Refresh() (changed bool) {
	a.mu.Lock()
	prev := a.snap.Load()
	var next *aclSnapshot
	serve := true
	switch {
	case prev == nil || prev.deps.changed():
		next, serve = a.load(prev)
	case prev.staged != nil:
		next = a.serve(prev)
	default:
		a.mu.Unlock()
		return false
	}
	a.snap.Store(next)
	served := a.onServed
	a.mu.Unlock()
	if serve && served != nil {
		served()
	}
	return true
}

// watchServed has served called when new rows go into force, until the returned unwatch.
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
// before the first good load forwards every query. The start serves what it read; every other good load stages its
// rows (see Refresh). serve is set when new rows go into force.
func (a *ACL) load(prev *aclSnapshot) (next *aclSnapshot, serve bool) {
	start := prev == nil
	if start {
		prev = &aclSnapshot{broken: true}
	}
	w := newConfWalker(a.open)
	maps.Copy(w.deps.entered, prev.deps.entered)
	err := w.file(a.path, 0)
	next = &aclSnapshot{
		deps: w.deps, rules: prev.rules, broken: prev.broken, held: prev.held, known: prev.known, failed: err != nil,
	}
	if err != nil {
		next.known = w.deps.read()
		maps.Copy(next.known, prev.known)
		meanwhile := "keeping the last good rules"
		if prev.broken {
			meanwhile = "forwarding every query"
		}
		a.logf("acl: %v; %s", err, meanwhile)
		return next, false
	}
	w.allowImplicit()
	rules := newACLRules(w.rows)
	next.staged, next.opened = &rules, w.opened
	if start {
		return a.serve(next), true
	}
	nowOrBefore := w.deps.counting()
	maps.Copy(nowOrBefore, prev.deps.counting())
	counts := func(path string) bool { return path == a.path || nowOrBefore[path] || prev.held[path] }
	changing := cmp.Or(next.deps.unlike(prev.deps, counts), prev.deps.unlike(next.deps, counts))
	if changing == "" && prev.staged != nil && prev.waited+1 < aclWaitLog {
		changing = next.deps.unlike(prev.deps, func(path string) bool { return !prev.known[path] })
	}
	switch {
	case prev.failed:
	case changing == "" && prev.staged != nil:
		return a.serve(prev), true // read from files since proven unchanged; the rows just read are not yet
	case changing == "":
		// no file that counts changed: the rules in force are these
		next.staged, next.known = nil, w.deps.read()
	case prev.staged != nil:
		if next.waited = prev.waited + 1; next.waited == aclWaitLog {
			meanwhile := "the last good rules stay in force"
			if prev.broken {
				meanwhile = "every query is still forwarded"
			}
			a.logf("acl: new rows still waiting: %s keeps changing; %s", changing, meanwhile)
		}
	}
	return next, false
}

// serve puts the rows staged in s in force; which files count starts again from the load that read them.
func (a *ACL) serve(s *aclSnapshot) *aclSnapshot {
	a.logf("acl: loaded %d entries from %d files starting at %s", s.staged.entries, s.opened, a.path)
	return &aclSnapshot{deps: s.deps, rules: *s.staged, held: s.deps.counting(), known: s.deps.read()}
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

// rowContinues reports whether a row's netblock, or the action of an access-control row, is not on its line: Unbound
// takes the next word of the file, whichever line it is on.
func rowContinues(line string) bool {
	words, ok := aclWords(line)
	if !ok || len(words) == 0 {
		return false
	}
	key, glued, found := strings.Cut(words[0], ":")
	values, need := len(words)-1, 1
	if glued != "" {
		values++
	}
	if key == "access-control" {
		need = 2
	}
	return found && values < need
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

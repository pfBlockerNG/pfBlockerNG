package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// anchorPf stands in for pfctl's anchors as pfSense 2.9 and 26.10 have them: a load replaces an anchor's rules and the tables it
// gives addresses, a table that a load names without any keeps its own, and one that no rule names any more stays until it is killed.
type anchorPf struct {
	mu     sync.Mutex
	rules  map[string][]string                       // anchor -> rules
	tables map[string]map[string]map[netip.Addr]bool // anchor -> table -> addresses
	sets   map[string]map[string]string              // anchor -> table without persist -> networks
	loads  []string                                  // the anchors loaded
	fail   func(args []string) bool
}

var (
	tableLine = regexp.MustCompile(`^table <([A-Za-z0-9_-]{1,31})> persist(?: \{ (.+) \})?$`)
	setLine   = regexp.MustCompile(`^table <([A-Za-z0-9_-]{1,31})> \{ (.+) \}$`)
	matchLine = regexp.MustCompile(`^match in (inet6?) from (\S+) to <([^>]+)> tag "pfb_zta_allowed"$`)
)

func (f *anchorPf) run(_ context.Context, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil && f.fail(args) {
		return nil, errors.New("exit status 1: the fake pfctl fails")
	}
	if len(args) > 0 && args[0] == "-q" {
		args = args[1:]
	}
	exists := false // an anchor is there while it, or one in it, holds something
	for a := range f.rules {
		exists = exists || len(f.rules[a])+len(f.tables[a])+len(f.sets[a]) > 0
	}
	if slices.Equal(args, []string{"-vsA"}) {
		if exists {
			return []byte("  crowdsec\n  userrules\n  userrules/pfb_zta\n"), nil
		}
		return []byte("  crowdsec\n  userrules\n"), nil
	}
	if len(args) < 3 || args[0] != "-a" {
		return nil, fmt.Errorf("the fake pfctl knows no %q", args)
	}
	anchor, args := args[1], args[2:]
	content := func() (string, error) {
		b, err := os.ReadFile(args[len(args)-1])
		return string(b), err
	}
	switch {
	case slices.Equal(args, []string{"-sr"}):
		return []byte(strings.ReplaceAll(strings.Join(f.rules[anchor], "\n"), `"`, "")), nil // it prints a tag without its quotes
	case slices.Equal(args, []string{"-vsT"}) && anchor == "userrules/pfb_zta/*":
		if !exists {
			return nil, errors.New("exit status 1: pfctl: Anchor does not exist.")
		}
		var b strings.Builder
		for a, tables := range f.tables {
			for name := range tables {
				fmt.Fprintf(&b, "-pa-r--\t%s@%s\n", name, a)
			}
		}
		for a, sets := range f.sets {
			for name := range sets {
				if a == ztaAnchor || strings.HasPrefix(a, ztaAnchor+"/") {
					fmt.Fprintf(&b, "--a-r--\t%s@%s\n", name, a)
				}
			}
		}
		return []byte(b.String()), nil
	case args[0] == "-f":
		text, err := content()
		if err != nil {
			return nil, err
		}
		f.loads = append(f.loads, anchor)
		f.rules[anchor] = nil
		if f.sets[anchor] == nil {
			f.sets[anchor] = map[string]string{}
		}
		if f.tables[anchor] == nil {
			f.tables[anchor] = map[string]map[netip.Addr]bool{}
		}
		for line := range strings.Lines(text) {
			line = strings.TrimSpace(line)
			if m := setLine.FindStringSubmatch(line); m != nil {
				f.sets[anchor][m[1]] = m[2]
				continue
			}
			if m := tableLine.FindStringSubmatch(line); m != nil {
				if m[2] != "" || f.tables[anchor][m[1]] == nil {
					f.tables[anchor][m[1]] = map[netip.Addr]bool{}
				}
				for _, a := range strings.Fields(m[2]) {
					f.tables[anchor][m[1]][netip.MustParseAddr(a)] = true
				}
				continue
			}
			f.rules[anchor] = append(f.rules[anchor], line)
		}
		return nil, nil
	case len(args) >= 4 && args[0] == "-t" && args[2] == "-T":
		if args[3] == "kill" && (f.tables[anchor][args[1]] == nil) { // of none, it is no error
			delete(f.sets[anchor], args[1])
			return nil, nil
		}
		if networks, ok := f.sets[anchor][args[1]]; ok && args[3] == "show" { // it prints a single address without its length
			return []byte("   " + strings.NewReplacer("/32", "", "/128", "", " ", "\n   ").Replace(networks) + "\n"), nil
		}
		table := f.tables[anchor][args[1]]
		if table == nil && args[3] != "add" && args[3] != "replace" {
			return nil, errors.New("exit status 255: pfctl: Table does not exist.")
		}
		switch args[3] {
		case "show":
			var b strings.Builder
			for a := range table {
				fmt.Fprintf(&b, "   %s\n", a)
			}
			return []byte(b.String()), nil
		case "kill":
			delete(f.tables[anchor], args[1])
			return nil, nil
		case "add", "delete", "replace":
			if args[3] == "replace" { // it makes a table that is not there
				table = map[netip.Addr]bool{}
				if f.tables[anchor] == nil {
					f.tables[anchor] = map[string]map[netip.Addr]bool{}
				}
				f.tables[anchor][args[1]] = table
			}
			text, err := content()
			if err != nil {
				return nil, err
			}
			for _, a := range strings.Fields(text) {
				if args[3] != "delete" {
					table[netip.MustParseAddr(a)] = true
				} else {
					delete(table, netip.MustParseAddr(a))
				}
			}
			return nil, nil
		}
	}
	return nil, fmt.Errorf("the fake pfctl knows no %q", args)
}

// open is every pair a rule allows, as "client destination", in order: what pf would tag as allowed.
func (f *anchorPf) open(t *testing.T) []string {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	pairs := []string{}
	for anchor, rules := range f.rules {
		if !strings.HasPrefix(anchor, "userrules/pfb_zta/") {
			continue
		}
		for _, r := range rules {
			m := matchLine.FindStringSubmatch(r)
			if m == nil || (m[1] == "inet6") != strings.Contains(m[2], ":") {
				t.Fatalf("anchor %s has the rule %q", anchor, r)
			}
			for a := range f.tables[anchor][m[3]] {
				pairs = append(pairs, m[2]+" "+a.String())
			}
		}
	}
	slices.Sort(pairs)
	return pairs
}

func (f *anchorPf) tableCount() (n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, tables := range f.tables {
		n += len(tables)
	}
	return n
}

func newAnchorTables(t *testing.T) (*pfTables, *anchorPf) {
	t.Helper()
	p, _ := newFakeTables(t)
	f := &anchorPf{rules: map[string][]string{}, tables: map[string]map[string]map[netip.Addr]bool{}, sets: map[string]map[string]string{}}
	p.run = f.run
	return p, f
}

// holes are pinholes of a minute, each given as "client destination".
func holes(pairs ...string) (all []link.Pinhole) {
	for _, p := range pairs {
		client, destination, _ := strings.Cut(p, " ")
		all = append(all, link.Pinhole{Client: netip.MustParseAddr(client), Destination: netip.MustParseAddr(destination), Seconds: 60})
	}
	return all
}

// carryOut runs one operation and reports what is open after it.
func carryOut(t *testing.T, p *pfTables, f *anchorPf, op string, c link.PinholeChange) []string {
	t.Helper()
	if _, err := p.pinholes(context.Background(), op, c); err != nil {
		t.Fatalf("%s = %v", op, err)
	}
	if left, err := os.ReadDir(p.tmpDir); err != nil || len(left) != 0 {
		t.Errorf("%s left %v (%v) in the temporary folder", op, left, err)
	}
	return f.open(t)
}

func TestPinholesOpenAndCloseInPf(t *testing.T) {
	p, f := newAnchorTables(t)
	is := func(when string, got []string, want ...string) {
		t.Helper()
		if slices.Sort(want); !slices.Equal(got, want) {
			t.Errorf("%s: open are %q; want %q", when, got, want)
		}
	}
	if _, err := p.pinholes(context.Background(), link.PinholesPatch, link.PinholeChange{Open: holes("10.0.0.1 192.0.2.1")}); err == nil || len(f.open(t)) != 0 {
		t.Errorf("a patch before any replace = %v; want an error, so that Core sends the whole", err)
	}
	// 10.0.0.1 and 10.0.0.65 share an anchor, as 2001:db8::1 does
	is("a replace", carryOut(t, p, f, link.PinholesReplace, link.PinholeChange{Interfaces: []string{"vtnet0", "igb0.20"},
		Open: holes("10.0.0.1 192.0.2.1", "10.0.0.1 192.0.2.2", "10.0.0.2 192.0.2.1", "2001:db8::1 2001:db8:1::1")}),
		"10.0.0.1 192.0.2.1", "10.0.0.1 192.0.2.2", "10.0.0.2 192.0.2.1", "2001:db8::1 2001:db8:1::1")
	root := strings.Join(f.rules["userrules/pfb_zta"], "\n")
	if !strings.HasPrefix(root, `match in on { vtnet0 igb0.20 } tag "pfb_zta_denied"`) || !strings.HasSuffix(root, `anchor "*" in on { vtnet0 igb0.20 }`) || !strings.Contains(root, " to (self) tag \"pfb_zta_allowed\"") ||
		!strings.Contains(root, " inet to { 255.255.255.255 224.0.0.0/4 (vtnet0:broadcast) (igb0.20:broadcast) } tag \"pfb_zta_allowed\"") ||
		!strings.Contains(root, " inet6 to { fe80::/10 ff00::/8 } tag \"pfb_zta_allowed\"") {
		t.Errorf("the rules of pfb_zta are:\n%s", root)
	}
	if last := f.loads[len(f.loads)-1]; last != "userrules/pfb_zta" {
		t.Errorf("the last anchor loaded is %s; want userrules/pfb_zta: no pinhole is missing once connections are tagged", last)
	}

	loads := len(f.loads)
	is("a patch of clients that have some", carryOut(t, p, f, link.PinholesPatch, link.PinholeChange{Open: holes("10.0.0.1 192.0.2.3", "10.0.0.2 192.0.2.1"), Close: holes("10.0.0.1 192.0.2.1")}),
		"10.0.0.1 192.0.2.2", "10.0.0.1 192.0.2.3", "10.0.0.2 192.0.2.1", "2001:db8::1 2001:db8:1::1")
	if len(f.loads) != loads {
		t.Errorf("it loaded the rules of %q; want none: only a new client needs a rule", f.loads[loads:])
	}
	is("a new client", carryOut(t, p, f, link.PinholesPatch, link.PinholeChange{Open: holes("10.0.0.65 192.0.2.9", "10.0.0.65 192.0.2.8")}),
		"10.0.0.1 192.0.2.2", "10.0.0.1 192.0.2.3", "10.0.0.2 192.0.2.1", "10.0.0.65 192.0.2.8", "10.0.0.65 192.0.2.9", "2001:db8::1 2001:db8:1::1")

	held, err := p.pinholes(context.Background(), link.PinholesList, link.PinholeChange{})
	var listed []string
	for _, h := range held {
		listed = append(listed, h.Client.String()+" "+h.Destination.String())
	}
	if slices.Sort(listed); err != nil || !slices.Equal(listed, f.open(t)) {
		t.Errorf("list = %q, %v; want %q", listed, err, f.open(t))
	}

	// one that closes and opens stays open; a client without a pinhole left goes with its rule and its table, and one that never
	// had any closes too
	is("a patch that closes a client's last", carryOut(t, p, f, link.PinholesPatch, link.PinholeChange{Open: holes("10.0.0.2 192.0.2.1"),
		Close: holes("10.0.0.2 192.0.2.1", "10.0.0.1 192.0.2.2", "10.0.0.1 192.0.2.3", "10.0.0.99 192.0.2.1")}),
		"10.0.0.2 192.0.2.1", "10.0.0.65 192.0.2.8", "10.0.0.65 192.0.2.9", "2001:db8::1 2001:db8:1::1")
	if n := f.tableCount(); n != 3 {
		t.Errorf("pf holds %d tables; want one for each of the 3 clients", n)
	}

	for range 2 { // it can run again to the same end
		is("another replace", carryOut(t, p, f, link.PinholesReplace, link.PinholeChange{Interfaces: []string{"vtnet0"}, Open: holes("10.0.0.65 192.0.2.7")}), "10.0.0.65 192.0.2.7")
		if n := f.tableCount(); n != 1 {
			t.Errorf("pf holds %d tables; want 1", n)
		}
	}
	loads = len(f.loads)
	for range 2 {
		is("a replace with no interface", carryOut(t, p, f, link.PinholesReplace, link.PinholeChange{}))
		if n := f.tableCount(); n != 0 || len(f.rules["userrules/pfb_zta"]) != 0 || f.loads[loads] != "userrules/pfb_zta" {
			t.Errorf("turned off: %d tables, rules %q, first load %s; want nothing left, and the tagging gone first", n, f.rules["userrules/pfb_zta"], f.loads[loads])
		}
	}
	if held, err := p.pinholes(context.Background(), link.PinholesList, link.PinholeChange{}); err != nil || len(held) != 0 {
		t.Errorf("list when it is off = %v, %v; want none", held, err)
	}
}

// Monitor logs what stays tagged as denied, so its rule comes after every pinhole's; without it no rule logs.
func TestMonitorLogsWhatStaysDenied(t *testing.T) {
	p, f := newAnchorTables(t)
	for _, monitor := range []bool{false, true} {
		c := link.PinholeChange{Interfaces: []string{"vtnet0", "igb0.20"}}
		if monitor {
			c.Monitor = link.Everyone()
		}
		carryOut(t, p, f, link.PinholesReplace, c)
		rules := f.rules["userrules/pfb_zta"]
		last := rules[len(rules)-1]
		if !monitor && slices.ContainsFunc(rules, func(r string) bool { return strings.Contains(r, " log ") }) {
			t.Errorf("without Monitor a rule logs:\n%s", strings.Join(rules, "\n"))
		}
		if want := `match in log on { vtnet0 igb0.20 } from <pfb_zta_monitor> flags S/SA tagged "pfb_zta_denied" ridentifier 177400701`; monitor && last != want {
			t.Errorf("the last rule is %q; want %q", last, want)
		}
	}
}

// Enforce rejects what stays tagged as denied, before any rule of the administrator, by rules in an anchor of their own after the
// tagging's, on whatever interface the tagging is. They log only what opens a connection. Monitor does not log it too, and the next replace without Enforce takes them away.
func TestEnforceRejectsWhatStaysDenied(t *testing.T) {
	p, f := newAnchorTables(t)
	on := link.PinholeChange{Interfaces: []string{"vtnet0", "igb0.20"}, Enforce: link.Everyone(), Open: holes("10.0.0.1 192.0.2.1")}
	want := []string{`block return in log quick from <pfb_zta_enforce> flags S/SA tagged "pfb_zta_denied" ridentifier 177400702`,
		`block return in quick from <pfb_zta_enforce> tagged "pfb_zta_denied" ridentifier 177400702`}
	for name, next := range map[string]link.PinholeChange{"Monitor": {Interfaces: []string{"vtnet0"}, Monitor: link.Everyone()}, "off": {}} {
		if got := carryOut(t, p, f, link.PinholesReplace, on); !slices.Equal(got, []string{"10.0.0.1 192.0.2.1"}) || !slices.Equal(f.rules[enforceAnchor], want) {
			t.Errorf("open are %q, and Enforce has the rules %q; want %q", got, f.rules[enforceAnchor], want)
		}
		if last := f.loads[len(f.loads)-1]; last != enforceAnchor || !(enforceAnchor > ztaAnchor) {
			t.Errorf("the last anchor loaded is %s; want %s, which pf also evaluates after %s: nothing is rejected before all is tagged", last, enforceAnchor, ztaAnchor)
		}
		if text := strings.Join(f.rules[ztaAnchor], "\n"); strings.Contains(text, " log ") {
			t.Errorf("the tagging logs too:\n%s", text)
		}
		carryOut(t, p, f, link.PinholesReplace, next)
		if len(f.rules[enforceAnchor]) != 0 {
			t.Errorf("after Enforce, %s: the rules %q are left", name, f.rules[enforceAnchor])
		}
	}
}

// A pf that takes only a part: what turns Enforce off empties it first, whatever fails after that, and a client whose anchor is refused
// holds up no other client's pinholes and no new exemption, nor does it take away the rules there are. Enforce does not start then.
func TestAPartThatPfRefusesHoldsUpNoOther(t *testing.T) {
	p, f := newAnchorTables(t)
	on := link.PinholeChange{Interfaces: []string{"vtnet0"}, Enforce: link.Everyone(), Open: holes("10.0.0.1 192.0.2.1")}
	for name, next := range map[string]link.PinholeChange{"Monitor": {Interfaces: []string{"vtnet0"}, Monitor: link.Everyone()}, "off": {}} {
		carryOut(t, p, f, link.PinholesReplace, on)
		f.fail = func(args []string) bool { return !slices.Contains(args, enforceAnchor) }
		if _, err := p.pinholes(t.Context(), link.PinholesReplace, next); err == nil || len(f.rules[enforceAnchor]) != 0 {
			t.Errorf("Enforce to %s while pf refuses all else = %v, and it still has %q; want an error, and Enforce gone", name, err, f.rules[enforceAnchor])
		}
		f.fail = nil
	}

	carryOut(t, p, f, link.PinholesReplace, on)
	carryOut(t, p, f, link.PinholesPatch, link.PinholeChange{Open: holes("10.0.0.5 192.0.2.1")}) // it closes after the refusals
	on.Internal = []string{"vtnet9"}
	on.Open = holes("10.0.0.1 192.0.2.1", "10.0.0.1 192.0.2.2", "10.0.0.2 192.0.2.1", "10.0.0.3 192.0.2.1", "10.0.0.4 192.0.2.1")
	f.fail = func(args []string) bool {
		return slices.Contains(args, bucketOf(netip.MustParseAddr("10.0.0.1"))) || slices.Contains(args, bucketOf(netip.MustParseAddr("10.0.0.4")))
	}
	fail := f.fail
	_, err := p.pinholes(t.Context(), link.PinholesReplace, on)
	if n := f.tableCount(); n != 3 {
		t.Errorf("%d tables; want 3: the table of 10.0.0.5 goes with its rules", n)
	}
	if want := []string{"10.0.0.1 192.0.2.1", "10.0.0.2 192.0.2.1", "10.0.0.3 192.0.2.1"}; err == nil || strings.Count(err.Error(), "the fake pfctl fails") != 1 || !slices.Equal(f.open(t), want) || len(f.rules[enforceAnchor]) == 0 {
		t.Errorf("two clients' anchors are refused = %v, open are %q, Enforce has %q; want the first error, %q, and the rules as they were", err, f.open(t), f.rules[enforceAnchor], want)
	}
	exempts := func() bool { return strings.Contains(strings.Join(f.rules[ztaAnchor], "\n"), "(vtnet9:network)") }
	if !exempts() {
		t.Errorf("a new exemption waits for the anchors of two clients:\n%s", strings.Join(f.rules[ztaAnchor], "\n"))
	}
	left := on // 10.0.0.1 alone is to be rejected from now on
	left.Enforce = []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32")}
	if _, err := p.pinholes(t.Context(), link.PinholesReplace, left); err == nil || len(f.rules[enforceAnchor]) == 0 || f.sets[enforceAnchor][enforceTable] != "10.0.0.1/32" {
		t.Errorf("clients taken off Enforce while two clients' anchors are refused = %v, Enforce has %q; want an error, and only 10.0.0.1", err, f.sets[enforceAnchor])
	}
	left.Enforce = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/30"), netip.MustParsePrefix("2001:db8::/64")} // the others' pinholes may be missing
	if _, err := p.pinholes(t.Context(), link.PinholesReplace, left); err == nil || f.sets[enforceAnchor][enforceTable] != "10.0.0.1/32" {
		t.Errorf("clients put on Enforce while two clients' anchors are refused = %v, Enforce has %q; want an error, and still only 10.0.0.1", err, f.sets[enforceAnchor])
	}
	left.Enforce = left.Enforce[1:] // 10.0.0.1 is taken off too
	if _, err := p.pinholes(t.Context(), link.PinholesReplace, left); err == nil || len(f.rules[enforceAnchor])+len(f.sets[enforceAnchor]) != 0 {
		t.Errorf("all clients replaced on Enforce while two clients' anchors are refused = %v, Enforce has %q and %q; want an error, and nothing", err, f.rules[enforceAnchor], f.sets[enforceAnchor])
	}
	f.fail = nil
	carryOut(t, p, f, link.PinholesReplace, on)
	f.fail = fail
	f.fail = nil
	carryOut(t, p, f, link.PinholesReplace, link.PinholeChange{Interfaces: on.Interfaces, Monitor: link.Everyone()})
	f.fail = fail
	if _, err := p.pinholes(t.Context(), link.PinholesReplace, on); err == nil || !exempts() || len(f.rules[enforceAnchor]) != 0 {
		t.Errorf("Monitor to Enforce while two clients' anchors are refused = %v, exempting %v, Enforce has %q; want an error, and only the exemption", err, exempts(), f.rules[enforceAnchor])
	}
}

// Suspended, nothing is rejected, whatever Core asks for later: the tagging and the pinholes stay.
func TestEnforceStaysSuspended(t *testing.T) {
	p, f := newAnchorTables(t)
	on := link.PinholeChange{Interfaces: []string{"vtnet0"}, Enforce: link.Everyone(), Open: holes("10.0.0.1 192.0.2.1")}
	carryOut(t, p, f, link.PinholesReplace, on)
	for range 2 {
		if err := p.suspendEnforce(t.Context(), false); err != nil {
			t.Fatal(err)
		}
		if len(f.rules[enforceAnchor]) != 0 || len(f.rules[ztaAnchor]) == 0 || len(f.open(t)) != 1 {
			t.Errorf("suspended: Enforce has %q, the tagging %q, open are %q; want the first alone gone", f.rules[enforceAnchor], f.rules[ztaAnchor], f.open(t))
		}
		if carryOut(t, p, f, link.PinholesReplace, on); len(f.rules[enforceAnchor]) != 0 {
			t.Errorf("a replace ended the suspension: Enforce has %q", f.rules[enforceAnchor])
		}
	}
	p, f = newAnchorTables(t)
	carryOut(t, p, f, link.PinholesReplace, on)
	f.fail = func(args []string) bool { return slices.Contains(args, enforceAnchor) }
	if err := p.suspendEnforce(t.Context(), false); err == nil {
		t.Error("a pfctl that fails = nil; want an error")
	}
	f.fail = nil
	if carryOut(t, p, f, link.PinholesReplace, on); len(f.rules[enforceAnchor]) == 0 {
		t.Error("a suspension that pf refused, and that nobody was told of, came with a later replace")
	}
	f.fail = func(args []string) bool { return slices.Contains(args, enforceAnchor) }
	if err := p.suspendEnforce(t.Context(), true); err == nil {
		t.Error("a pfctl that fails = nil; want an error")
	}
	f.fail = nil
	if carryOut(t, p, f, link.PinholesReplace, on); len(f.rules[enforceAnchor]) != 0 {
		t.Errorf("an earlier Outpost told of the suspension, and a replace loads %q", f.rules[enforceAnchor])
	}

	p, f = newAnchorTables(t)
	device := p.device
	p.device += ".gone"
	if err := p.suspendEnforce(t.Context(), false); err != nil {
		t.Errorf("without pf = %v; want nil: nothing is rejected", err)
	}
	p.device = device
	if carryOut(t, p, f, link.PinholesReplace, on); len(f.rules[enforceAnchor]) != 0 {
		t.Errorf("suspended without pf, and once it is back a replace loads %q", f.rules[enforceAnchor])
	}
}

// What is exempt is tagged as allowed by rules of the whole interface, before a pinhole's and Monitor's, and it goes with the
// next replace that does not name it.
func TestWhatIsExemptIsTaggedAsAllowed(t *testing.T) {
	p, f := newAnchorTables(t)
	networks := func(all ...string) (parsed []netip.Prefix) {
		for _, n := range all {
			parsed = append(parsed, netip.MustParsePrefix(n))
		}
		return parsed
	}
	change := link.PinholeChange{Interfaces: []string{"vtnet0"}, Monitor: link.Everyone(), Internal: []string{"vtnet0", "igb0.20"},
		ExemptTo: networks("10.8.0.0/16", "2001:db8:8::/48"), ExemptFrom: networks("192.168.1.9/32"), Open: holes("10.0.0.1 192.0.2.1")}
	if got := carryOut(t, p, f, link.PinholesReplace, change); !slices.Equal(got, []string{"10.0.0.1 192.0.2.1"}) {
		t.Errorf("open are %q", got)
	}
	rules := f.rules["userrules/pfb_zta"]
	want := []string{
		`match in on { vtnet0 } to <pfb_zta_exempt_to> tag "pfb_zta_allowed"`,
		`match in on { vtnet0 } from <pfb_zta_exempt_from> tag "pfb_zta_allowed"`,
		`match in on { vtnet0 } to { (vtnet0:network) (igb0.20:network) } tag "pfb_zta_allowed"`,
	}
	if len(rules) < 6 || !slices.Equal(rules[len(rules)-5:len(rules)-2], want) {
		t.Errorf("the rules are:\n%s\nwant before the last two:\n%s", strings.Join(rules, "\n"), strings.Join(want, "\n"))
	}
	if got := f.sets["userrules/pfb_zta"]; !maps.Equal(got, map[string]string{"pfb_zta_exempt_to": "10.8.0.0/16 2001:db8:8::/48", "pfb_zta_exempt_from": "192.168.1.9/32", "pfb_zta_monitor": "0.0.0.0/0 ::/0"}) {
		t.Errorf("the tables are %q", got)
	}
	if held, err := p.pinholes(context.Background(), link.PinholesList, link.PinholeChange{}); err != nil || len(held) != 1 {
		t.Errorf("list beside them = %v, %v; want the one pinhole", held, err)
	}

	change.Internal, change.ExemptTo, change.ExemptFrom, change.Monitor = nil, nil, nil, nil
	carryOut(t, p, f, link.PinholesReplace, change)
	if text := strings.Join(f.rules["userrules/pfb_zta"], "\n"); strings.Contains(text, "exempt") || strings.Contains(text, ":network") || len(f.sets["userrules/pfb_zta"]) != 0 {
		t.Errorf("with nothing exempt the rules are:\n%s\nand the tables %q", text, f.sets)
	}
	change.ExemptFrom = networks("192.168.1.9/32")
	carryOut(t, p, f, link.PinholesReplace, change)
	carryOut(t, p, f, link.PinholesReplace, link.PinholeChange{})
	if len(f.sets["userrules/pfb_zta"]) != 0 {
		t.Errorf("turned off, the tables are %q", f.sets)
	}
}

// Group Policies give clients modes and exempt destinations of their own: Monitor and Enforce each act on their own clients, and a destination
// is exempt for the clients of its policy alone. What the next replace does not name goes with its tables.
func TestClientsHaveModesAndExemptionsOfTheirOwn(t *testing.T) {
	p, f := newAnchorTables(t)
	networks := func(n string) []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix(n)} }
	change := link.PinholeChange{Interfaces: []string{"vtnet0"}, Monitor: networks("10.0.1.0/24"), Enforce: networks("10.0.2.0/24"),
		Exempt: []link.PinholeExemption{{From: networks("10.0.2.0/25"), To: networks("192.0.2.0/24")}, {From: networks("10.0.1.8/32"), To: networks("198.51.100.0/24")}}}
	carryOut(t, p, f, link.PinholesReplace, change)
	rules := f.rules[ztaAnchor]
	for _, want := range []string{`match in on { vtnet0 } from <pfb_zta_exempt_from_0> to <pfb_zta_exempt_to_0> tag "pfb_zta_allowed"`,
		`match in on { vtnet0 } from <pfb_zta_exempt_from_1> to <pfb_zta_exempt_to_1> tag "pfb_zta_allowed"`} {
		if !slices.Contains(rules, want) {
			t.Errorf("no rule %q in:\n%s", want, strings.Join(rules, "\n"))
		}
	}
	if last := rules[len(rules)-1]; !strings.Contains(last, " log ") || !strings.Contains(last, "from <pfb_zta_monitor>") {
		t.Errorf("the last rule of the tagging is %q; want Monitor's", last)
	}
	if want := map[string]string{"pfb_zta_monitor": "10.0.1.0/24", "pfb_zta_exempt_from_0": "10.0.2.0/25", "pfb_zta_exempt_to_0": "192.0.2.0/24",
		"pfb_zta_exempt_from_1": "10.0.1.8/32", "pfb_zta_exempt_to_1": "198.51.100.0/24"}; !maps.Equal(f.sets[ztaAnchor], want) {
		t.Errorf("the tables are %q; want %q", f.sets[ztaAnchor], want)
	}
	if want := map[string]string{"pfb_zta_enforce": "10.0.2.0/24"}; !maps.Equal(f.sets[enforceAnchor], want) || len(f.rules[enforceAnchor]) != 2 {
		t.Errorf("Enforce has the tables %q and the rules %q; want %q and two rules", f.sets[enforceAnchor], f.rules[enforceAnchor], want)
	}

	change.Exempt = change.Exempt[1:]
	carryOut(t, p, f, link.PinholesReplace, change)
	if want := map[string]string{"pfb_zta_monitor": "10.0.1.0/24", "pfb_zta_exempt_from_0": "10.0.1.8/32", "pfb_zta_exempt_to_0": "198.51.100.0/24"}; !maps.Equal(f.sets[ztaAnchor], want) {
		t.Errorf("with one exemption the tables are %q; want %q", f.sets[ztaAnchor], want)
	}
	change.Monitor, change.Enforce = nil, nil
	carryOut(t, p, f, link.PinholesReplace, change)
	if len(f.sets[enforceAnchor])+len(f.rules[enforceAnchor]) != 0 || strings.Contains(strings.Join(f.rules[ztaAnchor], "\n"), " log ") {
		t.Errorf("without Monitor and Enforce: %q, %q and %q", f.sets[enforceAnchor], f.rules[enforceAnchor], f.rules[ztaAnchor])
	}
	carryOut(t, p, f, link.PinholesReplace, link.PinholeChange{})
	if len(f.sets[ztaAnchor]) != 0 {
		t.Errorf("turned off, the tables are %q", f.sets[ztaAnchor])
	}
}

// The clients of a Group Policy that share have one table of what is open to all of them, beside the rules of the tagging. A patch changes that
// table without a new rule, a listing tells of it, and a replace that does not name the policy takes it away.
func TestClientsThatShareHaveATableOfDestinations(t *testing.T) {
	p, f := newAnchorTables(t)
	shared := func(destinations ...string) (all []link.Pinhole) {
		for _, d := range destinations {
			all = append(all, link.Pinhole{Shared: "0a1b2c3d", Destination: netip.MustParseAddr(d), Seconds: 60})
		}
		return all
	}
	const from, to = "pfb_zta_shared_from_0a1b2c3d", "pfb_zta_shared_to_0a1b2c3d"
	has := func(when string, want ...string) {
		t.Helper()
		var got []string
		for a := range f.tables[ztaAnchor][to] {
			got = append(got, a.String())
		}
		if slices.Sort(got); !slices.Equal(got, want) {
			t.Errorf("%s: open to those who share are %q; want %q", when, got, want)
		}
	}
	change := link.PinholeChange{Interfaces: []string{"vtnet0"}, Enforce: link.Everyone(), Open: append(shared("192.0.2.1", "2001:db8:1::1"), holes("10.0.0.1 192.0.2.7")...),
		Shared: []link.PinholeShare{{ID: "0a1b2c3d", From: []netip.Prefix{netip.MustParsePrefix("10.0.2.0/24"), netip.MustParsePrefix("2001:db8::/64")}}}}
	if got := carryOut(t, p, f, link.PinholesReplace, change); !slices.Equal(got, []string{"10.0.0.1 192.0.2.7"}) {
		t.Errorf("open to one client are %q", got)
	}
	has("a replace", "192.0.2.1", "2001:db8:1::1")
	rule := `match in on { vtnet0 } from <` + from + `> to <` + to + `> tag "pfb_zta_allowed"`
	if at := slices.Index(f.rules[ztaAnchor], rule); at < 1 || f.sets[ztaAnchor][from] != "10.0.2.0/24 2001:db8::/64" {
		t.Errorf("no rule %q after the tagging, or it is not for its clients: %q in\n%s", rule, f.sets[ztaAnchor], strings.Join(f.rules[ztaAnchor], "\n"))
	}

	loads := len(f.loads)
	carryOut(t, p, f, link.PinholesPatch, link.PinholeChange{Close: append(shared("192.0.2.1", "192.0.2.3"), holes("10.0.0.1 192.0.2.7")...), Open: shared("192.0.2.2", "192.0.2.3")})
	has("a patch", "192.0.2.2", "192.0.2.3", "2001:db8:1::1")
	if slices.Contains(f.loads[loads:], ztaAnchor) {
		t.Error("the patch loaded the rules of the tagging again")
	}
	held, err := p.pinholes(t.Context(), link.PinholesList, link.PinholeChange{})
	if err != nil || len(held) != 3 || slices.ContainsFunc(held, func(h link.Pinhole) bool { return h.Shared != "0a1b2c3d" || h.Client.IsValid() }) {
		t.Errorf("list = %v, %v; want the three that are shared", held, err)
	}
	change.Open = nil
	carryOut(t, p, f, link.PinholesReplace, change)
	has("a replace without a pinhole")
	carryOut(t, p, f, link.PinholesPatch, link.PinholeChange{Open: shared("192.0.2.2")})
	carryOut(t, p, f, link.PinholesPatch, link.PinholeChange{Close: shared("192.0.2.2")})
	has("a patch that closes the last")
	if !slices.Contains(f.rules[ztaAnchor], rule) {
		t.Error("the rule went with the last pinhole: the next patch opens nothing")
	}

	// what pf has no room for holds up no exemption
	change.Open, change.Internal = shared("192.0.2.4"), []string{"vtnet9"}
	f.fail = func(args []string) bool { return slices.Contains(args, to) }
	if _, err := p.pinholes(t.Context(), link.PinholesReplace, change); err == nil || !strings.Contains(strings.Join(f.rules[ztaAnchor], "\n"), "(vtnet9:network)") {
		t.Errorf("what is shared is refused = %v; want an error, and the exemption all the same:\n%s", err, strings.Join(f.rules[ztaAnchor], "\n"))
	}
	if _, err := p.pinholes(t.Context(), link.PinholesPatch, link.PinholeChange{Open: shared("192.0.2.5")}); err == nil {
		t.Error("a patch of what is shared that pf refuses is told as done")
	}
	change.Enforce = nil
	_, _ = p.pinholes(t.Context(), link.PinholesReplace, change)
	change.Enforce = link.Everyone()
	if _, err := p.pinholes(t.Context(), link.PinholesReplace, change); err == nil || len(f.rules[enforceAnchor]) > 0 {
		t.Errorf("Enforce starts although what is shared is refused (%v): %q", err, f.rules[enforceAnchor])
	}
	f.fail = nil
	carryOut(t, p, f, link.PinholesReplace, change)
	has("and the replace after it", "192.0.2.4")
	change.Shared, change.Open = nil, nil
	carryOut(t, p, f, link.PinholesReplace, change)
	if f.tables[ztaAnchor][to] != nil || len(f.sets[ztaAnchor]) != 0 {
		t.Errorf("without the policy the tables %v and %v are left", f.tables[ztaAnchor], f.sets[ztaAnchor])
	}
}

// Whatever client addresses there are, no two share a table, and its name fits pf's 31 characters.
func TestEachPinholeClientHasItsOwnTable(t *testing.T) {
	names := map[string]netip.Addr{}
	for _, c := range []string{"0.0.0.1", "10.0.0.1", "::a00:1", "255.255.255.255", "2001:db8::1", "2001:db8::1:0", "fbff:fbff:fbff:fbff:fbff:fbff:fbff:fbff", "ffff:ffff::ffff"} {
		a := netip.MustParseAddr(c)
		name := clientTable(a)
		if back, ok := tableClient(name); !ok || back != a || len(name) > 31 {
			t.Errorf("%s has the table %q, which reads back as %v, %v", a, name, back, ok)
		}
		names[name] = a
	}
	if len(names) != 8 {
		t.Errorf("8 clients have %d tables: %v", len(names), slices.Collect(maps.Keys(names)))
	}
	for _, other := range []string{"pfb_zta_", "pfb_zta_AAAA", "snort2c", "pfb_zta_??????????????????????"} {
		if c, ok := tableClient(other); ok {
			t.Errorf("the table %q reads as %v's", other, c)
		}
	}
}

// A pfctl that fails is the request's error, so that Core sends the whole again.
func TestAFailedPfctlFailsThePinholesRequest(t *testing.T) {
	start := link.PinholeChange{Interfaces: []string{"vtnet0"}, ExemptTo: []netip.Prefix{netip.MustParsePrefix("10.8.0.0/16")}, Open: holes("10.0.0.1 192.0.2.1", "10.0.0.1 192.0.2.2")}
	for name, c := range map[string]struct {
		op     string
		change link.PinholeChange
		args   string // the pfctl run that has all of them fails
	}{
		"adding to a table":      {link.PinholesPatch, link.PinholeChange{Open: holes("10.0.0.1 192.0.2.3")}, "add"},
		"deleting from a table":  {link.PinholesPatch, link.PinholeChange{Close: holes("10.0.0.1 192.0.2.1")}, "delete"},
		"reading a table":        {link.PinholesPatch, link.PinholeChange{Close: holes("10.0.0.1 192.0.2.1")}, "show"},
		"removing a table":       {link.PinholesPatch, link.PinholeChange{Close: holes("10.0.0.1 192.0.2.1", "10.0.0.1 192.0.2.2")}, "kill"},
		"reading the tagging":    {link.PinholesPatch, link.PinholeChange{Open: holes("10.0.0.1 192.0.2.3")}, "userrules/pfb_zta -sr"},
		"reading the rules":      {link.PinholesPatch, link.PinholeChange{Open: holes("10.0.0.1 192.0.2.3")}, "userrules/pfb_zta/b1 -sr"},
		"loading a rule":         {link.PinholesPatch, link.PinholeChange{Open: holes("10.0.0.2 192.0.2.3")}, "userrules/pfb_zta/b2 -f"},
		"a replace's client":     {link.PinholesReplace, start, "userrules/pfb_zta/b1"},
		"a replace's tagging":    {link.PinholesReplace, start, "userrules/pfb_zta -f"},
		"a replace's tables":     {link.PinholesReplace, start, "-vsT"},
		"turning it off":         {link.PinholesReplace, link.PinholeChange{}, "userrules/pfb_zta/b1"},
		"a replace's exemptions": {link.PinholesReplace, link.PinholeChange{Interfaces: start.Interfaces}, "pfb_zta_exempt_to kill"},
		"a replace's Enforce":    {link.PinholesReplace, link.PinholeChange{Interfaces: start.Interfaces, Enforce: link.Everyone()}, "userrules/pfb_zta_enforce"},
		"leaving Enforce":        {link.PinholesReplace, start, "userrules/pfb_zta_enforce"},
		"a listing":              {link.PinholesList, link.PinholeChange{}, "show"},
	} {
		p, f := newAnchorTables(t)
		if _, err := p.pinholes(context.Background(), link.PinholesReplace, start); err != nil {
			t.Fatal(err)
		}
		f.fail = func(args []string) bool {
			return !slices.ContainsFunc(strings.Fields(c.args), func(a string) bool { return !slices.Contains(args, a) })
		}
		if _, err := p.pinholes(context.Background(), c.op, c.change); err == nil {
			t.Errorf("%s fails: %s = nil; want an error", name, c.op)
		}
	}
	p, _ := newAnchorTables(t)
	p.device = p.device + ".gone"
	if _, err := p.pinholes(context.Background(), link.PinholesReplace, start); err == nil {
		t.Error("a replace without pf = nil; want an error")
	}
	if _, err := p.pinholes(context.Background(), link.PinholesReplace, link.PinholeChange{}); err != nil {
		t.Errorf("turning it off without pf = %v; want nil: there is nothing to turn off", err)
	}
}

// A pinholes request does not wait for a tables request, and those of its own kind run one at a time.
func TestPinholesRequestsHaveAQueueOfTheirOwn(t *testing.T) {
	p, f := newAnchorTables(t)
	busy, release := make(chan struct{}), make(chan struct{})
	p.run = func(ctx context.Context, args ...string) ([]byte, error) {
		if args[0] == "-vvs" { // the tables request's
			close(busy)
			<-release
			return nil, nil
		}
		return f.run(ctx, args...)
	}
	old := pf
	pf = p
	t.Cleanup(func() { pf = old })
	core := serving(t, t.TempDir())
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	counted := make(chan error, 1)
	go func() {
		_, err := link.AskTables(ctx, core, []string{"counts"}, nil)
		counted <- err
	}()
	<-busy
	if _, err := link.AskPinholes(ctx, core, link.PinholesReplace, link.PinholeChange{Interfaces: []string{"vtnet0"}, Open: holes("10.0.0.1 192.0.2.1")}); err != nil {
		t.Errorf("a replace beside a tables request that runs = %v; want it carried out", err)
	}
	if got := f.open(t); !slices.Equal(got, []string{"10.0.0.1 192.0.2.1"}) {
		t.Errorf("open are %q", got)
	}
	close(release)
	if err := <-counted; err != nil {
		t.Errorf("counts = %v", err)
	}
}

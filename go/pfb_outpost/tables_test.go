package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// pfCall is one pfctl run the fake saw: its argument vector, and for `-f <file>` (not /dev/null) the file's mode and
// content at the time of the run.
type pfCall struct {
	args    []string
	file    string
	mode    os.FileMode
	content string
}

func (c pfCall) String() string { return strings.Join(c.args, " ") }

// fakePfctl stands in for /sbin/pfctl: it keeps the tables pf would hold and answers the commands the driver runs.
type fakePfctl struct {
	mu     sync.Mutex
	tables map[string][]string // table -> addresses, in insertion order
	states string              // `pfctl -s states` output
	rules  string              // `pfctl -v -s rules` output
	calls  []pfCall
	failOn func(args []string) error
}

// newFakeTables is a driver over a fake pfctl, with pf present.
func newFakeTables(t *testing.T) (*pfTables, *fakePfctl) {
	t.Helper()
	dir := t.TempDir()
	f := &fakePfctl{tables: map[string][]string{}}
	p := &pfTables{run: f.run, pfctl: filepath.Join(dir, "pfctl"), device: filepath.Join(dir, "pf"), tmpDir: t.TempDir()}
	if err := os.WriteFile(p.pfctl, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.device, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return p, f
}

func (f *fakePfctl) run(_ context.Context, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	call := pfCall{args: slices.Clone(args)}
	if i := slices.Index(args, "-f"); i >= 0 && i+1 < len(args) && args[i+1] != "/dev/null" {
		call.file = args[i+1]
		info, err := os.Stat(call.file)
		if err != nil {
			return nil, fmt.Errorf("fake pfctl: %w", err)
		}
		call.mode = info.Mode().Perm()
		data, err := os.ReadFile(call.file)
		if err != nil {
			return nil, fmt.Errorf("fake pfctl: %w", err)
		}
		call.content = string(data)
	}
	f.calls = append(f.calls, call)
	if f.failOn != nil {
		if err := f.failOn(args); err != nil {
			return nil, err
		}
	}
	switch {
	case len(args) == 6 && args[0] == "-t" && args[2] == "-T" && args[4] == "-f":
		lines := strings.Fields(call.content)
		have, exists := f.tables[args[1]]
		switch args[3] {
		case "add":
			for _, line := range lines {
				if !slices.Contains(have, line) {
					have = append(have, line)
				}
			}
			f.tables[args[1]] = have
		case "replace":
			f.tables[args[1]] = lines
		case "delete":
			if !exists {
				return nil, errors.New("pfctl: Table does not exist.")
			}
			f.tables[args[1]] = slices.DeleteFunc(have, func(a string) bool { return slices.Contains(lines, a) })
		default:
			return nil, fmt.Errorf("fake pfctl: unexpected table op %q", args[3])
		}
		return nil, nil
	case len(args) == 4 && args[0] == "-t" && args[2] == "-T" && args[3] == "flush":
		if _, ok := f.tables[args[1]]; !ok {
			return nil, errors.New("pfctl: Table does not exist.")
		}
		f.tables[args[1]] = nil
		return nil, nil
	case slices.Equal(args, []string{"-vvs", "Tables"}):
		var b strings.Builder
		names := make([]string, 0, len(f.tables))
		for name := range f.tables {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			fmt.Fprintf(&b, "-pa-r--\t%s\n\tAddresses:   %d\n\tCleared:     Thu Nov 19 08:00:00 2026\n", name, len(f.tables[name]))
		}
		return []byte(b.String()), nil
	case slices.Equal(args, []string{"-s", "states"}):
		return []byte(f.states), nil
	case slices.Equal(args, []string{"-v", "-s", "rules"}):
		return []byte(f.rules), nil
	case len(args) >= 2 && args[0] == "-k":
		return nil, nil
	}
	return nil, fmt.Errorf("fake pfctl: unexpected command %q", args)
}

func (f *fakePfctl) table(name string) ([]string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	have, ok := f.tables[name]
	out := slices.Clone(have)
	slices.Sort(out)
	return out, ok
}

// takeCalls returns the calls since the last takeCalls and forgets them.
func (f *fakePfctl) takeCalls() []pfCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	calls := f.calls
	f.calls = nil
	return calls
}

func callStrings(calls []pfCall) []string {
	out := make([]string, 0, len(calls))
	for _, c := range calls {
		out = append(out, c.String())
	}
	return out
}

// list is a request's address list as Core sends it: a pipe holding content, closed.
func list(t *testing.T, content string) []*os.File {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	r, w := os.NewFile(uintptr(fds[1]), "list"), os.NewFile(uintptr(fds[0]), "list")
	t.Cleanup(func() { _ = r.Close() })
	go func() { _, _ = w.WriteString(content); _ = w.Close() }()
	return []*os.File{r}
}

// ask serves the request args, with content as its list unless it is nil.
func ask(t *testing.T, p *pfTables, content *string, args ...string) link.TablesAnswer {
	t.Helper()
	var files []*os.File
	if content != nil {
		files = list(t, *content)
		args = append(args, strconv.Itoa(len(*content)))
	}
	return p.serve(context.Background(), link.Job{Name: link.Tables, Args: args}, files)
}

func text(s string) *string { return &s }

func assertTable(t *testing.T, f *fakePfctl, name string, want ...string) {
	t.Helper()
	got, exists := f.table(name)
	if !exists {
		t.Fatalf("table %s does not exist; want %v", name, want)
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("table %s = %v; want %v", name, got, want)
	}
}

// Each family Core names is its fixed table: v4 is crowdsec_v4, v6 is crowdsec_v6. Ensure creates a missing table empty
// and keeps what an existing one holds.
func TestEachFamilyIsItsOwnTable(t *testing.T) {
	p, f := newFakeTables(t)
	f.tables["crowdsec_v4"] = []string{"192.0.2.99"}
	for _, fam := range []string{"v4", "v6"} {
		if a := ask(t, p, nil, "ensure", fam); a.Err != "" {
			t.Fatalf("ensure %s = %q", fam, a.Err)
		}
	}
	want := []string{"-t crowdsec_v4 -T add -f /dev/null", "-t crowdsec_v6 -T add -f /dev/null"}
	if got := callStrings(f.takeCalls()); !slices.Equal(got, want) {
		t.Fatalf("calls = %q; want %q", got, want)
	}
	assertTable(t, f, "crowdsec_v4", "192.0.2.99")
	assertTable(t, f, "crowdsec_v6")
}

// The Outpost touches no table but the bouncer's two, and runs nothing it was not built for: any other family, operation or
// shape of request is refused before pfctl runs.
func TestAnyOtherTableOrRequestIsRefused(t *testing.T) {
	p, f := newFakeTables(t)
	for name, j := range map[string]link.Job{
		"another family":         {Args: []string{"ensure", "v5"}},
		"a table's name":         {Args: []string{"flush", "crowdsec_v4"}},
		"another table":          {Args: []string{"flush", "pfB_PRI1_v4"}},
		"no family":              {Args: []string{"ensure"}},
		"an extra argument":      {Args: []string{"counts", "v4"}},
		"another operation":      {Args: []string{"kill-table", "v4"}},
		"no operation":           {},
		"an environment":         {Args: []string{"counts"}, Env: []string{"PFB_X=1"}},
		"a list without its fd":  {Args: []string{"replace", "v4", "10"}},
		"a list's size as table": {Args: []string{"replace", "v4"}},
	} {
		j.Name = link.Tables
		if a := p.serve(context.Background(), j, nil); !strings.HasPrefix(a.Err, "refused: ") {
			t.Errorf("%s (%q): answer %+v; want it refused", name, j.Args, a)
		}
	}
	if got := callStrings(f.takeCalls()); len(got) != 0 {
		t.Fatalf("refused requests ran pfctl: %q", got)
	}
}

// A replace loads the list, validated and in pfctl's form, from a 0600 file removed afterwards; a patch deletes, then adds.
func TestReplaceAndPatchLoadTheirListThroughA0600File(t *testing.T) {
	p, f := newFakeTables(t)
	if a := ask(t, p, text("198.51.100.10\n203.0.113.0/24\n198.51.100.11/32\n"), "replace", "v4"); a.Err != "" {
		t.Fatalf("replace = %q", a.Err)
	}
	if a := ask(t, p, text("+198.51.100.20\n-198.51.100.10\n+192.0.2.0/24\n-203.0.113.0/24\n"), "patch", "v4"); a.Err != "" {
		t.Fatalf("patch = %q", a.Err)
	}
	if a := ask(t, p, text("2001:db8:beef::/48\n2001:db8:dead::1\n"), "replace", "v6"); a.Err != "" {
		t.Fatalf("replace v6 = %q", a.Err)
	}
	type op struct{ args, content string }
	var ops []op
	for _, c := range f.takeCalls() {
		if c.mode != 0o600 {
			t.Errorf("%s: file mode %o; want 600", c, c.mode)
		}
		if _, err := os.Stat(c.file); !os.IsNotExist(err) {
			t.Errorf("%s: file left behind", c)
		}
		ops = append(ops, op{strings.Join(c.args[:4], " "), c.content})
	}
	want := []op{
		{"-t crowdsec_v4 -T replace", "198.51.100.10\n203.0.113.0/24\n198.51.100.11\n"},
		{"-t crowdsec_v4 -T delete", "198.51.100.10\n203.0.113.0/24\n"},
		{"-t crowdsec_v4 -T add", "198.51.100.20\n192.0.2.0/24\n"},
		{"-t crowdsec_v6 -T replace", "2001:db8:beef::/48\n2001:db8:dead::1\n"},
	}
	if !slices.Equal(ops, want) {
		t.Fatalf("file-fed pfctl calls = %q; want %q", ops, want)
	}
	assertTable(t, f, "crowdsec_v4", "198.51.100.11", "198.51.100.20", "192.0.2.0/24")
}

// An empty replace empties the table; a patch without deletes runs no delete, and one without adds no add.
func TestAnEmptyReplaceEmptiesAndAOneSidedPatchRunsOneSide(t *testing.T) {
	p, f := newFakeTables(t)
	f.tables["crowdsec_v6"] = []string{"2001:db8::1"}
	ask(t, p, text(""), "replace", "v6")
	ask(t, p, text("+2001:db8::2\n"), "patch", "v6")
	ask(t, p, text("-2001:db8::2\n"), "patch", "v6")
	var got []string
	for _, c := range f.takeCalls() {
		got = append(got, strings.Join(c.args[:4], " ")+" "+strconv.Quote(c.content))
	}
	want := []string{`-t crowdsec_v6 -T replace ""`, `-t crowdsec_v6 -T add "2001:db8::2\n"`, `-t crowdsec_v6 -T delete "2001:db8::2\n"`}
	if !slices.Equal(got, want) {
		t.Fatalf("calls = %q; want %q", got, want)
	}
	assertTable(t, f, "crowdsec_v6")
}

// A list with anything but the family's addresses and prefixes (a hostname pfctl would resolve, a negation, a table, a zoned
// or mapped address, another family) is refused whole, before pfctl runs.
func TestAListWithAnythingButTheFamilysAddressesIsRefusedWhole(t *testing.T) {
	p, f := newFakeTables(t)
	for _, bad := range []string{"example.com", "!192.0.2.1", "<crowdsec_v6>", "192.0.2.1 192.0.2.2", "fe80::1%em0",
		"::ffff:192.0.2.1", "2001:db8::1", "192.0.2.0/33", "-f /etc/master.passwd", " 192.0.2.1"} {
		if a := ask(t, p, text("198.51.100.10\n"+bad+"\n"), "replace", "v4"); !strings.HasPrefix(a.Err, "refused: ") {
			t.Errorf("replace v4 with %q: answer %+v; want it refused", bad, a)
		}
	}
	for _, bad := range []string{"192.0.2.1", "fe80::1%em0", "::ffff:192.0.2.1"} {
		if a := ask(t, p, text("2001:db8::1\n"+bad+"\n"), "replace", "v6"); !strings.HasPrefix(a.Err, "refused: ") {
			t.Errorf("replace v6 with %q: answer %+v; want it refused", bad, a)
		}
	}
	for _, bad := range []string{"192.0.2.1", "*192.0.2.1"} {
		if a := ask(t, p, text(bad+"\n"), "patch", "v4"); !strings.HasPrefix(a.Err, "refused: ") {
			t.Errorf("patch v4 with the line %q: answer %+v; want it refused", bad, a)
		}
	}
	for _, bad := range []string{"192.0.2.0/24", "fe80::1%em0"} {
		if a := ask(t, p, text(bad+"\n"), "kill"); !strings.HasPrefix(a.Err, "refused: ") {
			t.Errorf("kill with %q: answer %+v; want it refused", bad, a)
		}
	}
	if got := callStrings(f.takeCalls()); len(got) != 0 {
		t.Fatalf("refused lists ran pfctl: %q", got)
	}
}

// A list over the byte cap, or cut short of the size its request declared, is refused before pfctl runs: a truncated list
// is never loaded as the whole set.
func TestAListOverTheCapOrCutShortIsRefused(t *testing.T) {
	p, f := newFakeTables(t)
	over := p.serve(context.Background(), link.Job{Name: link.Tables, Args: []string{"replace", "v4", strconv.Itoa(link.MaxTableList + 1)}},
		list(t, "198.51.100.10\n"))
	short := p.serve(context.Background(), link.Job{Name: link.Tables, Args: []string{"replace", "v4", "40"}}, list(t, "198.51.100.10\n"))
	for name, a := range map[string]link.TablesAnswer{"over the cap": over, "cut short": short} {
		if !strings.HasPrefix(a.Err, "refused: ") {
			t.Errorf("a list %s: answer %+v; want it refused", name, a)
		}
	}
	if got := callStrings(f.takeCalls()); len(got) != 0 {
		t.Fatalf("refused lists ran pfctl: %q", got)
	}
}

// Counts reads both families in one pfctl run: a table pf does not list is missing, with no count.
func TestCountsReadsBothFamiliesInOneRun(t *testing.T) {
	p, f := newFakeTables(t)
	f.tables["crowdsec_v6"] = []string{"2001:db8::1", "2001:db8::2"}
	f.tables["pfB_PRI1_v4"] = []string{"192.0.2.1"}
	a := ask(t, p, nil, "counts")
	want := link.TablesAnswer{Counts: map[string]link.TableCount{"v4": {}, "v6": {N: 2, Exists: true}}}
	if !reflect.DeepEqual(a, want) {
		t.Fatalf("counts = %+v; want %+v", a, want)
	}
	if got := callStrings(f.takeCalls()); !slices.Equal(got, []string{"-vvs Tables"}) {
		t.Fatalf("calls = %q; want one table listing", got)
	}
}

// A pfctl that cannot list the tables is an error: Core never reads it as both tables missing.
func TestACountsFailureIsAnErrorNotMissingTables(t *testing.T) {
	p, f := newFakeTables(t)
	f.failOn = func([]string) error { return errors.New("pfctl: Operation not permitted") }
	a := ask(t, p, nil, "counts")
	if a.Err == "" || !strings.Contains(a.Err, "Operation not permitted") || a.Counts != nil {
		t.Fatalf("counts with pfctl failing = %+v; want the error and no counts", a)
	}
}

// Flush empties a family's table that exists, never creates one that does not, and does nothing where pf is not there.
func TestFlushEmptiesOnlyATableThatExists(t *testing.T) {
	p, f := newFakeTables(t)
	f.tables["crowdsec_v6"] = []string{"2001:db8::1", "2001:db8::2"}
	for _, fam := range []string{"v4", "v6"} {
		if a := ask(t, p, nil, "flush", fam); a.Err != "" {
			t.Fatalf("flush %s = %q", fam, a.Err)
		}
	}
	want := []string{"-vvs Tables", "-vvs Tables", "-t crowdsec_v6 -T flush"}
	if got := callStrings(f.takeCalls()); !slices.Equal(got, want) {
		t.Fatalf("calls = %q; want %q", got, want)
	}
	assertTable(t, f, "crowdsec_v6")
	if _, exists := f.table("crowdsec_v4"); exists {
		t.Fatal("flush created crowdsec_v4")
	}
	f.failOn = func([]string) error { return errors.New("pfctl: Operation not permitted") }
	if a := ask(t, p, nil, "flush", "v6"); a.Err == "" {
		t.Fatal("flush with its table read failing = no error; want the error, so the host retries")
	}
	f.failOn = nil
	_ = f.takeCalls()
	if err := os.Remove(p.device); err != nil {
		t.Fatal(err)
	}
	if a := ask(t, p, nil, "flush", "v6"); a.Err != "" {
		t.Fatalf("flush without pf = %q; want nothing done", a.Err)
	}
	if a := ask(t, p, nil, "ensure", "v6"); !strings.Contains(a.Err, "pf is not available") {
		t.Fatalf("ensure without pf = %+v; want the missing device named", a)
	}
	if got := callStrings(f.takeCalls()); len(got) != 0 {
		t.Fatalf("calls without pf = %q; want none", got)
	}
}

// KillStates reads the states once and kills, from and to it, each listed address that has any: one without states is left.
func TestKillStatesKillsOnlyAddressesWithStates(t *testing.T) {
	p, f := newFakeTables(t)
	f.states = "vtnet0 tcp 192.168.1.1:22 <- 198.51.100.10:50122       ESTABLISHED:ESTABLISHED\n" +
		"vtnet0 tcp 192.168.1.1:443 <- 198.51.100.99:40000       ESTABLISHED:ESTABLISHED\n" +
		"vtnet0 tcp 2001:db8::10[443] <- 2001:db8:dead::1[51515]       ESTABLISHED:ESTABLISHED\n"
	if a := ask(t, p, text("198.51.100.10\n198.51.100.11\n2001:db8:dead::1\n"), "kill"); a.Err != "" {
		t.Fatalf("kill = %q", a.Err)
	}
	want := []string{"-s states", "-k 198.51.100.10", "-k 0.0.0.0/0 -k 198.51.100.10", "-k 2001:db8:dead::1", "-k ::/0 -k 2001:db8:dead::1"}
	if got := callStrings(f.takeCalls()); !slices.Equal(got, want) {
		t.Fatalf("calls = %q; want %q", got, want)
	}
}

// Counters are the absolute sums of each family's inbound block rules, across interfaces; other tables' rules are not summed.
func TestCountersAreEachFamilysAbsoluteRuleSums(t *testing.T) {
	p, f := newFakeTables(t)
	f.rules = "block drop in quick on vtnet0 inet from <crowdsec_v4> to any label \"CrowdSec IPv4\"\n" +
		"  [ Evaluations: 9 Packets: 7 Bytes: 420 States: 0 ]\n" +
		"block drop in quick on vtnet1 inet from <crowdsec_v4> to any label \"CrowdSec IPv4\"\n" +
		"  [ Evaluations: 9 Packets: 3 Bytes: 180 States: 0 ]\n" +
		"block drop in quick inet from <pfB_PRI1_v4> to any label \"pfB\"\n" +
		"  [ Evaluations: 9 Packets: 50 Bytes: 5000 States: 0 ]\n" +
		"block drop in quick inet6 from <crowdsec_v6> to any label \"CrowdSec IPv6\"\n" +
		"  [ Evaluations: 9 Packets: 2 Bytes: 160 States: 0 ]\n"
	a := ask(t, p, nil, "counters")
	want := link.TablesAnswer{Counters: map[string]link.RuleCounters{"v4": {Packets: 10, Bytes: 600}, "v6": {Packets: 2, Bytes: 160}}}
	if !reflect.DeepEqual(a, want) {
		t.Fatalf("counters = %+v; want %+v", a, want)
	}
}

// A failed pfctl reaches Core as the request's error.
func TestAFailedLoadIsTheAnswersError(t *testing.T) {
	p, f := newFakeTables(t)
	f.failOn = func(args []string) error {
		if slices.Contains(args, "add") {
			return errors.New("pfctl: Cannot allocate memory")
		}
		return nil
	}
	if a := ask(t, p, text("+192.0.2.1\n"), "patch", "v4"); !strings.Contains(a.Err, "Cannot allocate memory") {
		t.Fatalf("patch with pfctl failing = %+v; want its error", a)
	}
}

// Core asks over its job link as it runs, and the Outpost's own driver answers.
func TestCoreAsksTheOutpostForItsTables(t *testing.T) {
	p, f := newFakeTables(t)
	old := pf
	pf = p
	t.Cleanup(func() { pf = old })
	c := serving(t, t.TempDir())
	if _, err := link.AskTables(context.Background(), c, []string{"replace", "v4"}, []byte("192.0.2.1\n")); err != nil {
		t.Fatalf("replace = %v", err)
	}
	a, err := link.AskTables(context.Background(), c, []string{"counts"}, nil)
	if err != nil || a.Counts["v4"] != (link.TableCount{N: 1, Exists: true}) {
		t.Fatalf("counts = %+v, %v; want crowdsec_v4 holding 1", a, err)
	}
	if _, err := link.AskTables(context.Background(), c, []string{"ensure", "v5"}, nil); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("ensure v5 = %v; want it refused", err)
	}
	assertTable(t, f, "crowdsec_v4", "192.0.2.1")
}

func TestPreflightNeedsPfctlAndTheDevice(t *testing.T) {
	dir := t.TempDir()
	pfctlPath := filepath.Join(dir, "pfctl")
	dev := filepath.Join(dir, "pf")
	if err := preflight(pfctlPath, dev); err == nil || !strings.Contains(err.Error(), pfctlPath) {
		t.Fatalf("preflight without pfctl = %v; want an error naming it", err)
	}
	if err := os.WriteFile(pfctlPath, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := preflight(pfctlPath, dev); err == nil || !strings.Contains(err.Error(), dev) {
		t.Fatalf("preflight without the device = %v; want an error naming it", err)
	}
	if err := os.WriteFile(dev, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := preflight(pfctlPath, dev); err != nil {
		t.Fatalf("preflight with both = %v", err)
	}
	if err := os.Chmod(pfctlPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := preflight(pfctlPath, dev); err == nil {
		t.Fatal("preflight accepted a pfctl that is not executable")
	}
}

// A kill from an address that fails still runs the kill of the states to it, and the request reports the failure (#5248).
func TestAFailedKillFromAnAddressStillTriesTheStatesToIt(t *testing.T) {
	p, f := newFakeTables(t)
	f.states = "vtnet0 tcp 192.168.1.1:22 <- 198.51.100.10:50122       ESTABLISHED:ESTABLISHED\n"
	f.failOn = func(args []string) error {
		if slices.Equal(args, []string{"-k", "198.51.100.10"}) {
			return errors.New("pfctl: timed out")
		}
		return nil
	}
	if a := ask(t, p, text("198.51.100.10\n"), "kill"); a.Err == "" {
		t.Fatal("kill reported no error; want the failed command's")
	}
	want := []string{"-s states", "-k 198.51.100.10", "-k 0.0.0.0/0 -k 198.51.100.10"}
	if got := callStrings(f.takeCalls()); !slices.Equal(got, want) {
		t.Fatalf("calls = %q; want %q", got, want)
	}
}

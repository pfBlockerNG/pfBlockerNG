//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

const coreUID = 1000

// fakeNft records each refill script (nft -f -) and answers it with out and err; it answers each listing of a set
// (nft -t list set <family> <table> <set>) with listed. before, when set, runs first, with nft's arguments.
type fakeNft struct {
	mu      sync.Mutex
	scripts []string
	lists   [][]string
	out     string
	err     error
	listed  func(set string) ([]byte, error)
	before  func(args []string)
}

func (f *fakeNft) run(stdin []byte, args ...string) ([]byte, error) {
	f.mu.Lock()
	before := f.before
	f.mu.Unlock()
	if before != nil {
		before(args)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if slices.Equal(args, []string{"-f", "-"}) {
		f.scripts = append(f.scripts, string(stdin))
		return []byte(f.out), f.err
	}
	f.lists = append(f.lists, args)
	if f.listed == nil {
		return nil, nil
	}
	return f.listed(args[len(args)-1])
}

// ran is every refill script nft ran.
func (f *fakeNft) ran() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.scripts...)
}

// newTestServer makes a server of the set folder dir with a fake nft, whose peers all have Core's user id.
func newTestServer(t *testing.T, dir string) (*server, *fakeNft) {
	t.Helper()
	f := &fakeNft{}
	s := newServer(dir, "inet andaru", coreUID, f.run, t.Logf)
	s.peerUID = func(*net.UnixConn) (uint32, error) { return coreUID, nil }
	return s, f
}

// listening serves s at a fresh socket and returns a function that connects to it, as Core does.
func listening(t *testing.T, s *server) func() *net.UnixConn {
	t.Helper()
	sockDir, err := os.MkdirTemp("", "nft") // short: a socket path is at most 107 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	path := filepath.Join(sockDir, "jobs")
	ln, err := listen(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o660 {
		t.Fatalf("the socket's mode = %v (%v); want 0660", fi.Mode().Perm(), err)
	}
	go func() { _ = s.serve(ln) }()
	return func() *net.UnixConn {
		c, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: path, Net: "unixpacket"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
}

// askFor sends one tables request on a connection of its own, as Core does, and returns the answer.
func askFor(t *testing.T, dial func() *net.UnixConn, args []string, list []byte) (link.TablesAnswer, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute) // fails a stuck request only
	defer cancel()
	a, err := link.AskTables(ctx, dial(), args, list)
	if errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("STUCK: tables %v was not answered within a minute", args)
	}
	return a, err
}

// ask is askFor's error.
func ask(t *testing.T, dial func() *net.UnixConn, args []string, list []byte) error {
	t.Helper()
	_, err := askFor(t, dial, args, list)
	return err
}

func fileOf(t *testing.T, dir, set string) (string, bool) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, set))
	if errors.Is(err, os.ErrNotExist) {
		return "", false
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b), true
}

// A replace writes the family's set file, sorted and unique, leaves no temporary file, and refills the set whole in one
// nft transaction.
func TestAReplaceWritesTheFileAndRefillsTheSetWhole(t *testing.T) {
	dir := t.TempDir()
	s, nft := newTestServer(t, dir)
	dial := listening(t, s)
	if err := ask(t, dial, []string{"replace", "v4"}, []byte("198.51.100.7\n192.0.2.0/24\n192.0.2.7\n198.51.100.7\n")); err != nil {
		t.Fatalf("replace = %v", err)
	}
	body := "192.0.2.0/24\n192.0.2.7\n198.51.100.7\n"
	if got, _ := fileOf(t, dir, "crowdsec_v4"); got != body {
		t.Errorf("the set's file = %q; want %q", got, body)
	}
	if _, err := os.Stat(filepath.Join(dir, ".crowdsec_v4.tmp")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the temporary file is left: %v", err)
	}
	want := "flush set inet andaru crowdsec_v4\nadd element inet andaru crowdsec_v4 { 192.0.2.0/24, 192.0.2.7, 198.51.100.7 }\n"
	if got := nft.ran(); len(got) != 1 || got[0] != want {
		t.Errorf("nft ran %q; want once %q", got, want)
	}
}

// A long list is added in statements of chunk elements each, all in the one transaction; an empty list only flushes.
func TestTheRefillAddsALongListInChunks(t *testing.T) {
	var body, first, second strings.Builder
	for i := range chunk + 2 {
		a := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}).String()
		body.WriteString(a + "\n")
		w := &first
		if i >= chunk {
			w = &second
		}
		if w.Len() > 0 {
			w.WriteString(", ")
		}
		w.WriteString(a)
	}
	want := "flush set ip t s_v4\nadd element ip t s_v4 { " + first.String() + " }\nadd element ip t s_v4 { " + second.String() + " }\n"
	if got := string(script("ip t", "s_v4", []byte(body.String()))); got != want {
		t.Errorf("the script of %d lines is not two statements of %d and 2 elements", chunk+2, chunk)
	}
	if got := string(script("ip t", "s_v4", nil)); got != "flush set ip t s_v4\n" {
		t.Errorf("the script of an empty list = %q; want the flush alone", got)
	}
}

// One line that is not a canonical address or prefix of the family refuses the whole request: the file and the set are left
// as they were.
func TestABadLineRefusesTheWholeRequest(t *testing.T) {
	for _, c := range []struct{ op, fam, list string }{
		{"replace", "v4", "192.0.2.1-192.0.2.9\n"},       // a range
		{"replace", "v4", "192.0.2.1\n2001:db8::1\n"},    // the other family
		{"replace", "v6", "192.0.2.1\n"},                 // the other family
		{"replace", "v4", "192.0.2.1/24\n"},              // host bits
		{"replace", "v6", "fe80::1%eth0\n"},              // a zone
		{"replace", "v6", "::ffff:192.0.2.1\n"},          // IPv4-mapped
		{"replace", "v6", "::ffff:0:0/96\n"},             // an IPv4-mapped prefix
		{"replace", "v4", "192.0.2.1\n\n198.51.100.7\n"}, // an empty line
		{"replace", "v4", "192.0.2.1\n198.51.100.7"},     // no final newline
		{"replace", "v4", "192.0.2.1/32\n"},              // a host spelled as a prefix
		{"replace", "v4", "192.0.2.0/024\n"},             // a length not in canonical decimal
		{"replace", "v6", "2001:DB8::1\n"},               // not the canonical spelling
		{"replace", "v4", "# comment\n"},                 // a comment
		{"replace", "v4", " 192.0.2.1\n"},                // a blank
		{"patch", "v4", "192.0.2.1\n"},                   // neither + nor -
		{"patch", "v4", "+192.0.2.1\n-192.0.2.1/24\n"},   // host bits
		{"patch", "v6", "+2001:db8::1\n-192.0.2.1\n"},    // the other family
	} {
		dir := t.TempDir()
		set := tableOf[c.fam]
		old := "198.51.100.0/24\n"
		if c.fam == "v6" {
			old = "2001:db8::/32\n"
		}
		if err := os.WriteFile(filepath.Join(dir, set), []byte(old), 0o644); err != nil {
			t.Fatal(err)
		}
		s, nft := newTestServer(t, dir)
		err := ask(t, listening(t, s), []string{c.op, c.fam}, []byte(c.list))
		if err == nil || !strings.HasPrefix(err.Error(), "refused: ") {
			t.Errorf("%s %s %q = %v; want it refused", c.op, c.fam, c.list, err)
		}
		if got, _ := fileOf(t, dir, set); got != old {
			t.Errorf("%s %s %q changed the file to %q", c.op, c.fam, c.list, got)
		}
		if got := nft.ran(); len(got) > 0 {
			t.Errorf("%s %s %q ran nft: %q", c.op, c.fam, c.list, got)
		}
	}
}

// Both families and an empty list are replaced.
func TestGoodListsAreReplaced(t *testing.T) {
	for _, c := range []struct{ fam, list string }{
		{"v6", "2001:db8::/32\n2001:db8::7\n"},
		{"v4", ""},
	} {
		dir := t.TempDir()
		s, nft := newTestServer(t, dir)
		if err := ask(t, listening(t, s), []string{"replace", c.fam}, []byte(c.list)); err != nil {
			t.Errorf("replace %s %q = %v", c.fam, c.list, err)
		}
		if got, ok := fileOf(t, dir, tableOf[c.fam]); !ok || got != c.list || len(nft.ran()) != 1 {
			t.Errorf("replace %s %q: file %q (%v), nft ran %d times; want the list and one run", c.fam, c.list, got, ok, len(nft.ran()))
		}
	}
}

// A replace with the body the set's last good refill wrote runs no nft; a fresh Outpost, which knows of none, runs it.
func TestAnIdenticalReplaceRunsNoNft(t *testing.T) {
	dir := t.TempDir()
	s, nft := newTestServer(t, dir)
	dial := listening(t, s)
	for _, list := range []string{"192.0.2.7\n198.51.100.7\n", "198.51.100.7\n192.0.2.7\n"} { // the same body, in another order
		if err := ask(t, dial, []string{"replace", "v4"}, []byte(list)); err != nil {
			t.Fatalf("replace = %v", err)
		}
	}
	if got := len(nft.ran()); got != 1 {
		t.Fatalf("two identical replaces ran nft %d times; want once", got)
	}
	fresh, freshNft := newTestServer(t, dir)
	if err := ask(t, listening(t, fresh), []string{"replace", "v4"}, []byte("192.0.2.7\n198.51.100.7\n")); err != nil {
		t.Fatalf("replace = %v", err)
	}
	if got := len(freshNft.ran()); got != 1 {
		t.Fatalf("a fresh Outpost ran nft %d times for the body on file; want once", got)
	}
}

// A refill nft fails is answered with nft's error; the file holds the new body, and the same request runs nft again. A
// replace with the last good body after a failed one runs nft too: the kernel and the file no longer hold it.
func TestAFailedRefillIsAnErrorAndTriedAgain(t *testing.T) {
	dir := t.TempDir()
	s, nft := newTestServer(t, dir)
	dial := listening(t, s)
	good, next := []byte("192.0.2.7\n"), []byte("198.51.100.7\n")
	if err := ask(t, dial, []string{"replace", "v4"}, good); err != nil {
		t.Fatalf("replace = %v", err)
	}
	nft.mu.Lock()
	nft.out, nft.err = "Error: Could not process rule: Cannot allocate memory\n", errors.New("exit status 1")
	nft.mu.Unlock()
	for range 2 {
		err := ask(t, dial, []string{"replace", "v4"}, next)
		if err == nil || !strings.Contains(err.Error(), "Cannot allocate memory") {
			t.Fatalf("replace nft fails = %v; want nft's error", err)
		}
		if got, _ := fileOf(t, dir, "crowdsec_v4"); got != string(next) {
			t.Fatalf("the file = %q after a failed refill; want the new body %q", got, next)
		}
	}
	nft.mu.Lock()
	nft.out, nft.err = "", nil
	nft.mu.Unlock()
	if err := ask(t, dial, []string{"replace", "v4"}, good); err != nil {
		t.Fatalf("replace = %v", err)
	}
	if got := len(nft.ran()); got != 4 {
		t.Fatalf("nft ran %d times; want 4: the good replace, both failed ones, and the good body again", got)
	}
	if got, _ := fileOf(t, dir, "crowdsec_v4"); got != string(good) {
		t.Fatalf("the file = %q; want %q", got, good)
	}
}

// A set or table that does not exist is a refill that ended well: the file is kept for the platform to fill the set from.
// Any other error beside it is a failure.
func TestAMissingSetIsAGoodRefill(t *testing.T) {
	dir := t.TempDir()
	s, nft := newTestServer(t, dir)
	dial := listening(t, s)
	nft.mu.Lock()
	nft.err = errors.New("exit status 1")
	nft.out = "/dev/stdin:1:23-30: Error: No such file or directory; did you mean set 'crowdsec_v6' in table inet 'andaru'?\n" +
		"flush set inet andaru crowdsec_v4\n                      ^^^^^^^^^^^\n" +
		"/dev/stdin:2:25-32: Error: No such file or directory\n"
	nft.mu.Unlock()
	if err := ask(t, dial, []string{"replace", "v4"}, []byte("192.0.2.7\n")); err != nil {
		t.Fatalf("replace of a set nft does not hold = %v; want it to end well", err)
	}
	if got, _ := fileOf(t, dir, "crowdsec_v4"); got != "192.0.2.7\n" {
		t.Fatalf("the file = %q; want the body kept", got)
	}
	nft.mu.Lock()
	nft.out += "/dev/stdin:3:1-4: Error: syntax error\n"
	nft.mu.Unlock()
	if err := ask(t, dial, []string{"replace", "v4"}, []byte("192.0.2.8\n")); err == nil {
		t.Fatal("replace with a syntax error beside the missing set ended well")
	}
	nft.mu.Lock()
	nft.out = ""
	nft.mu.Unlock()
	if err := ask(t, dial, []string{"replace", "v4"}, []byte("192.0.2.9\n")); err == nil {
		t.Fatal("replace whose nft failed with no output ended well")
	}
}

// A patch deletes its - lines from the file and adds its + lines (a line both deleted and added stays, as on pfSense, which
// deletes first), then refills the set whole from the merged file. A patch with no file starts from an empty one.
func TestAPatchMergesIntoTheFileAndRefillsTheSetWhole(t *testing.T) {
	dir := t.TempDir()
	s, nft := newTestServer(t, dir)
	dial := listening(t, s)
	if err := ask(t, dial, []string{"patch", "v6"}, []byte("+2001:db8::2\n+2001:db8::1\n")); err != nil {
		t.Fatalf("patch with no file = %v", err)
	}
	if got, _ := fileOf(t, dir, "crowdsec_v6"); got != "2001:db8::1\n2001:db8::2\n" {
		t.Fatalf("the file after a patch with no file = %q", got)
	}
	if err := ask(t, dial, []string{"replace", "v4"}, []byte("192.0.2.1\n192.0.2.2\n192.0.2.4\n")); err != nil {
		t.Fatalf("replace = %v", err)
	}
	if err := ask(t, dial, []string{"patch", "v4"}, []byte("+10.0.0.0/8\n+192.0.2.3\n+192.0.2.4\n-192.0.2.1\n-192.0.2.4\n-203.0.113.9\n")); err != nil {
		t.Fatalf("patch = %v", err)
	}
	body := "10.0.0.0/8\n192.0.2.2\n192.0.2.3\n192.0.2.4\n"
	if got, _ := fileOf(t, dir, "crowdsec_v4"); got != body {
		t.Fatalf("the file after the patch = %q; want %q", got, body)
	}
	ran := nft.ran()
	if want := string(script("inet andaru", "crowdsec_v4", []byte(body))); len(ran) != 3 || ran[2] != want {
		t.Fatalf("nft ran %q; want the patch to refill %q whole", ran, want)
	}
}

// An ensure makes an empty file when there is none and keeps an existing one; it runs no nft, since the platform declares
// the set.
func TestAnEnsureMakesAnEmptyFileAndKeepsAnExistingOne(t *testing.T) {
	dir := t.TempDir()
	s, nft := newTestServer(t, dir)
	dial := listening(t, s)
	if err := ask(t, dial, []string{"ensure", "v6"}, nil); err != nil {
		t.Fatalf("ensure = %v", err)
	}
	if got, ok := fileOf(t, dir, "crowdsec_v6"); !ok || got != "" {
		t.Fatalf("after an ensure with no file: %q (%v); want an empty file", got, ok)
	}
	if err := ask(t, dial, []string{"replace", "v4"}, []byte("192.0.2.7\n")); err != nil {
		t.Fatalf("replace = %v", err)
	}
	if err := ask(t, dial, []string{"ensure", "v4"}, nil); err != nil {
		t.Fatalf("ensure = %v", err)
	}
	if got, _ := fileOf(t, dir, "crowdsec_v4"); got != "192.0.2.7\n" {
		t.Fatalf("an ensure changed an existing file to %q", got)
	}
	if got := len(nft.ran()); got != 1 {
		t.Fatalf("nft ran %d times; want only the replace's run", got)
	}
}

// A flush empties the file and the set.
func TestAFlushEmptiesTheFileAndTheSet(t *testing.T) {
	dir := t.TempDir()
	s, nft := newTestServer(t, dir)
	dial := listening(t, s)
	if err := ask(t, dial, []string{"replace", "v4"}, []byte("192.0.2.7\n")); err != nil {
		t.Fatalf("replace = %v", err)
	}
	if err := ask(t, dial, []string{"flush", "v4"}, nil); err != nil {
		t.Fatalf("flush = %v", err)
	}
	if got, ok := fileOf(t, dir, "crowdsec_v4"); !ok || got != "" {
		t.Fatalf("after a flush: %q (%v); want an empty file", got, ok)
	}
	if ran := nft.ran(); len(ran) != 2 || ran[1] != "flush set inet andaru crowdsec_v4\n" {
		t.Fatalf("nft ran %q; want the flush's refill", ran)
	}
}

// Counts answers each family's file entries, and whether nft holds its set; a listing that fails otherwise is an error,
// never a set missing.
func TestCountsAnswersTheFilesEntriesAndWhetherTheSetsExist(t *testing.T) {
	dir := t.TempDir()
	s, nft := newTestServer(t, dir)
	dial := listening(t, s)
	if err := ask(t, dial, []string{"replace", "v4"}, []byte("192.0.2.0/24\n192.0.2.7\n")); err != nil {
		t.Fatalf("replace = %v", err)
	}
	nft.mu.Lock()
	nft.listed = func(set string) ([]byte, error) {
		if set == "crowdsec_v6" {
			return []byte("Error: No such file or directory\nlist set inet andaru crowdsec_v6\n"), errors.New("exit status 1")
		}
		return nil, nil
	}
	nft.mu.Unlock()
	a, err := askFor(t, dial, []string{"counts"}, nil)
	want := map[string]link.TableCount{"v4": {N: 2, Exists: true}, "v6": {N: 0, Exists: false}}
	if err != nil || len(a.Counts) != 2 || a.Counts["v4"] != want["v4"] || a.Counts["v6"] != want["v6"] {
		t.Fatalf("counts = %+v, %v; want %+v", a, err, want)
	}
	nft.mu.Lock()
	if got, want := nft.lists[0], []string{"-t", "list", "set", "inet", "andaru", "crowdsec_v4"}; !slices.Equal(got, want) {
		t.Errorf("nft listed with %q; want %q", got, want)
	}
	nft.listed = func(string) ([]byte, error) {
		return []byte("Error: Operation not permitted\n"), errors.New("exit status 1")
	}
	nft.mu.Unlock()
	if _, err := askFor(t, dial, []string{"counts"}, nil); err == nil || !strings.Contains(err.Error(), "Operation not permitted") {
		t.Fatalf("counts whose listing fails = %v; want the error", err)
	}
}

// The operations that do not run on this platform yet, malformed requests, and every other job are refused, each in the
// form Core reads its answer in; a hook is skipped.
func TestEverythingElseIsRefused(t *testing.T) {
	dir := t.TempDir()
	s, nft := newTestServer(t, dir)
	dial := listening(t, s)
	for _, c := range []struct {
		args []string
		list []byte
	}{
		{[]string{"kill"}, []byte("192.0.2.7\n")},
		{[]string{"counters"}, nil},
		{[]string{"fill", "pfB_Abuse_v4"}, []byte("192.0.2.7\n")},
		{[]string{"drop", "pfB_Abuse_v4"}, nil},
		{[]string{"replace", "v5"}, []byte("192.0.2.7\n")},
		{[]string{"ensure", "v5"}, nil},
		{[]string{"replace", "v4"}, nil},
		{[]string{"flush"}, nil},
		{[]string{"counts", "v4"}, nil},
		{[]string{"flush", "v4"}, []byte("192.0.2.7\n")},
	} {
		if err := ask(t, dial, c.args, c.list); err == nil || !strings.HasPrefix(err.Error(), "refused: ") {
			t.Errorf("tables %v = %v; want it refused", c.args, err)
		}
	}
	job := func(j link.Job) link.Outcome {
		t.Helper()
		ctrl, err := link.Start(dial(), j, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer ctrl.Close()
		var o link.Outcome
		if err := json.NewDecoder(ctrl).Decode(&o); err != nil {
			t.Fatalf("the %s job's outcome: %v", j.Name, err)
		}
		return o
	}
	for _, name := range []string{"apply", "settings", "iphole", "counters", "maintenance", "metrics", "nosuchjob"} {
		if o := job(link.Job{Name: name}); o.Exit != 126 || !strings.HasPrefix(o.Err, "refused: ") || o.Skipped != "" {
			t.Errorf("the %s job = %+v; want exit 126, refused", name, o)
		}
	}
	if o := job(link.Job{Name: "hook", Args: []string{"pre", "x.sh"}}); o != (link.Outcome{Exit: 126, Skipped: "hooks do not run on this platform"}) {
		t.Errorf("the hook job = %+v; want it skipped", o)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if b, _, err := link.Ask(ctx, dial(), link.Listeners); err != nil || !strings.HasPrefix(b.Err, "refused: ") {
		t.Errorf("listeners = %+v, %v; want it refused", b, err)
	}
	if _, err := link.AskPlatform(ctx, dial()); err == nil || !strings.Contains(err.Error(), "refused: ") {
		t.Errorf("platform = %v; want it refused", err)
	}
	if got := nft.ran(); len(got) > 0 {
		t.Errorf("refused requests ran nft: %q", got)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) > 0 {
		t.Errorf("refused requests left %v in the set folder (%v)", entries, err)
	}
}

// A connection from a user other than Core's is closed unanswered.
func TestOnlyCoresUserIsAdmitted(t *testing.T) {
	dir := t.TempDir()
	s, nft := newTestServer(t, dir)
	s.peerUID = func(*net.UnixConn) (uint32, error) { return coreUID + 1, nil }
	if err := ask(t, listening(t, s), []string{"replace", "v4"}, []byte("192.0.2.7\n")); err == nil {
		t.Fatal("a replace from another user was answered")
	}
	if _, ok := fileOf(t, dir, "crowdsec_v4"); ok || len(nft.ran()) > 0 {
		t.Fatal("a replace from another user wrote the file or ran nft")
	}
}

// holdLock takes the set lock of dir as the platform does, on a file description of its own.
func holdLock(t *testing.T, dir string) *os.File {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_RDONLY|os.O_CREATE, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

// While the platform holds the set lock, a replace writes nothing and runs no nft; once the lock is released, it completes.
func TestAReplaceWaitsForTheSetLock(t *testing.T) {
	dir := t.TempDir()
	s, nft := newTestServer(t, dir)
	waiting := make(chan struct{})
	s.waiting = func() { close(waiting) }
	dial := listening(t, s)
	held := holdLock(t, dir)
	answered := make(chan error, 1)
	c := dial()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		_, err := link.AskTables(ctx, c, []string{"replace", "v4"}, []byte("192.0.2.7\n"))
		answered <- err
	}()
	<-waiting // the replace tried the lock and found it held
	if _, ok := fileOf(t, dir, "crowdsec_v4"); ok {
		t.Fatal("the replace wrote the file while the platform held the lock")
	}
	if _, err := os.Stat(filepath.Join(dir, ".crowdsec_v4.tmp")); err == nil {
		t.Fatal("the replace wrote its temporary file while the platform held the lock")
	}
	if got := nft.ran(); len(got) > 0 {
		t.Fatal("the replace ran nft while the platform held the lock")
	}
	select {
	case err := <-answered:
		t.Fatalf("the replace answered (%v) while the platform held the lock", err)
	default:
	}
	_ = held.Close()
	if err := <-answered; err != nil {
		t.Fatalf("replace = %v", err)
	}
	if got, _ := fileOf(t, dir, "crowdsec_v4"); got != "192.0.2.7\n" || len(nft.ran()) != 1 {
		t.Fatalf("after the lock was released: file %q, nft ran %d times; want the body and one run", got, len(nft.ran()))
	}
}

// An operation that waits out lockWait for the set lock fails without writing a file or running nft.
func TestTheWaitForTheSetLockIsBounded(t *testing.T) {
	dir := t.TempDir()
	s, nft := newTestServer(t, dir)
	never := make(chan time.Time)
	s.after = func(d time.Duration) <-chan time.Time {
		if d != lockWait {
			return never
		}
		c := make(chan time.Time, 1)
		c <- time.Time{}
		return c
	}
	dial := listening(t, s)
	holdLock(t, dir)
	for _, c := range []struct {
		args []string
		list []byte
	}{
		{[]string{"replace", "v4"}, []byte("192.0.2.7\n")},
		{[]string{"patch", "v4"}, []byte("+192.0.2.7\n")},
		{[]string{"flush", "v4"}, nil},
		{[]string{"ensure", "v4"}, nil},
	} {
		if err := ask(t, dial, c.args, c.list); err == nil || !strings.Contains(err.Error(), "still held") {
			t.Fatalf("tables %v = %v; want the lock's wait to end in an error", c.args, err)
		}
	}
	if _, ok := fileOf(t, dir, "crowdsec_v4"); ok || len(nft.ran()) > 0 {
		t.Fatal("an operation that never got the lock wrote the file or ran nft")
	}
}

func TestUsageErrorsExit2AndAFailedListenExits1(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{
		{},
		{"--jobs-socket", dir + "/j", "--core-uid", "1000"},
		{"--jobs-socket", "j", "--core-uid", "1000", "--set-dir", dir},
		{"--jobs-socket", dir + "/j", "--core-uid", "core", "--set-dir", dir},
		{"--jobs-socket", dir + "/j", "--core-uid", "1000", "--set-dir", dir, "--table", "inet andaru; flush ruleset"},
		{"--jobs-socket", dir + "/j", "--core-uid", "1000", "--set-dir", dir, "--table", "andaru"},
		{"--jobs-socket", dir + "/j", "--core-uid", "1000", "--set-dir", dir, "--nft", "nft"},
		{"--jobs-socket", dir + "/j", "--core-uid", "1000", "--set-dir", dir, "extra"},
		{"--bogus"},
	} {
		var stderr strings.Builder
		if got := run(args, &stderr); got != 2 {
			t.Errorf("run(%q) = %d; want 2 (stderr %q)", args, got, stderr.String())
		}
	}
	var stderr strings.Builder
	if got := run([]string{"--jobs-socket", dir + "/none/j", "--core-uid", "1000", "--set-dir", dir}, &stderr); got != 1 {
		t.Errorf("run with no socket folder = %d; want 1 (stderr %q)", got, stderr.String())
	}
}

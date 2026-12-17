package main

import (
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// stagedTestEnv marks a test run from a copy of the test program that another account can execute.
const stagedTestEnv = "PFB_OUTPOST_TEST_STAGED"

// servingFeeds is serving, with feeds as what the localfeed job reads with.
func servingFeeds(t *testing.T, feeds localFeeds) *net.UnixConn {
	t.Helper()
	mine, theirs, err := link.Pair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	go serveJobs(mine, dir, "", feeds, newListeners(dir, dir, "", t.Logf), nil, t.Logf)
	c, err := net.FileConn(theirs)
	_ = theirs.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c.(*net.UnixConn)
}

func writeFeed(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The localfeed job (#4454) writes the bytes of a local feed that sits directly in one of the driver's folders, a symlink
// that stays in one included, to the job's stdout.
func TestTheLocalFeedJobServesAFileDirectlyInAnAllowedFolder(t *testing.T) {
	allowed, other := t.TempDir(), t.TempDir()
	writeFeed(t, filepath.Join(allowed, "list.txt"), "192.0.2.1\n198.51.100.0/24\n")
	if err := os.Symlink(filepath.Join(allowed, "list.txt"), filepath.Join(allowed, "alias.txt")); err != nil {
		t.Fatal(err)
	}
	// the folder as configured may itself be a link, as pfSense's /var is on some installs
	if err := os.Symlink(allowed, filepath.Join(other, "via")); err != nil {
		t.Fatal(err)
	}
	t.Setenv(readerSentinelEnv, "1") // the reader, run with an empty environment, never sees it
	c := servingFeeds(t, localFeeds{dirs: []string{filepath.Join(other, "via")}})
	for _, u := range []string{"file://" + filepath.Join(allowed, "list.txt"), "file://localhost" + filepath.Join(allowed, "alias.txt")} {
		ctrl, out := startOn(t, c, link.Job{Name: "localfeed", Args: []string{u}})
		if o := outcome(t, ctrl); o.Exit != 0 || o.Err != "" || o.Signal != 0 {
			t.Errorf("%s: outcome %+v, want exit 0", u, o)
		}
		if got, err := io.ReadAll(out); err != nil || string(got) != "192.0.2.1\n198.51.100.0/24\n" {
			t.Errorf("%s: served %q (%v), want the file's bytes", u, got, err)
		}
	}
}

// A path outside the driver's folders, a symlink that leaves them, a file below one of them, anything that is no regular
// file and a URL that is no local file:// one are refused by the reader, all with the same reason, and a request that is not
// one URL by the Outpost before anything runs.
func TestTheLocalFeedJobRefusesWhatIsNotARegularFileDirectlyInAnAllowedFolder(t *testing.T) {
	allowed, other := t.TempDir(), t.TempDir()
	writeFeed(t, filepath.Join(other, "secret.txt"), "root's own\n")
	if err := os.Symlink(filepath.Join(other, "secret.txt"), filepath.Join(allowed, "escape.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(allowed, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFeed(t, filepath.Join(allowed, "sub", "deeper.txt"), "192.0.2.1\n")
	if err := syscall.Mkfifo(filepath.Join(allowed, "fifo"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeFeed(t, filepath.Join(allowed, "list.txt"), "192.0.2.1\n") // the URL cases name a feed the reader would serve
	c := servingFeeds(t, localFeeds{dirs: []string{allowed}})
	for _, p := range []string{
		"file://" + filepath.Join(other, "secret.txt"),
		"file://" + filepath.Join(allowed, "escape.txt"),
		"file://" + allowed + "/../" + filepath.Base(other) + "/secret.txt",
		"file://" + filepath.Join(allowed, "sub", "deeper.txt"),
		"file://" + filepath.Join(allowed, "sub"),
		"file://" + filepath.Join(allowed, "fifo"),
		"file://" + filepath.Join(allowed, "missing.txt"),
		"file://otherhost" + filepath.Join(allowed, "list.txt"),
		filepath.Join(allowed, "list.txt"),
		"http://192.0.2.1" + filepath.Join(allowed, "list.txt"),
	} {
		ctrl, out := startOn(t, c, link.Job{Name: "localfeed", Args: []string{p}})
		o := outcome(t, ctrl)
		got, _ := io.ReadAll(out)
		if want := p + " is not a regular file directly in a folder a local feed may sit in\n"; o.Exit != 1 || string(got) != want {
			t.Errorf("%s: outcome %+v, wrote %q; want exit 1 and %q", p, o, got, want)
		}
	}
	for _, j := range []link.Job{
		{Name: "localfeed"},
		{Name: "localfeed", Args: []string{"file://" + filepath.Join(other, "secret.txt"), "extra"}},
		{Name: "localfeed", Args: []string{"file://" + filepath.Join(other, "secret.txt")}, Env: []string{"PFB_X=1"}},
	} {
		ctrl, out := startOn(t, c, j)
		o := outcome(t, ctrl)
		if o.Exit != 126 || !strings.Contains(o.Err, "refused") {
			t.Errorf("%+v: outcome %+v, want refused (126 and why)", j, o)
		}
		if got, _ := io.ReadAll(out); strings.Contains(string(got), "root's own") {
			t.Errorf("%+v: served %q, want nothing", j, got)
		}
	}
}

// The credential reaches the read itself: one the Outpost cannot take (root's, for a test that is not root) fails the job
// instead of serving the file with the Outpost's own rights.
func TestTheLocalFeedJobsReadRunsWithTheCredentialItWasGiven(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may take any credential")
	}
	allowed := t.TempDir()
	writeFeed(t, filepath.Join(allowed, "list.txt"), "192.0.2.1\n")
	c := servingFeeds(t, localFeeds{dirs: []string{allowed}, cred: &syscall.Credential{Uid: 0, Gid: 0, NoSetGroups: true}})
	ctrl, out := startOn(t, c, link.Job{Name: "localfeed", Args: []string{"file://" + filepath.Join(allowed, "list.txt")}})
	o := outcome(t, ctrl)
	if got, _ := io.ReadAll(out); o.Exit == 0 || strings.Contains(string(got), "192.0.2.1") {
		t.Errorf("outcome %+v, served %q; want the job failed, not run with the Outpost's own rights", o, got)
	}
}

// The Outpost, which runs as root, resolves no path of a localfeed request (#4783 review): its answer is the same whatever the
// path names, so nothing it does as root depends on a file Core may not see. The reader, run with Core's credential, resolves it.
func TestTheLocalFeedJobsLookupTouchesNoPath(t *testing.T) {
	allowed := t.TempDir()
	writeFeed(t, filepath.Join(allowed, "list.txt"), "192.0.2.1\n")
	cred := &syscall.Credential{Uid: 1500, Gid: 1500, Groups: []uint32{1500}}
	feeds := localFeeds{dirs: []string{allowed}, cred: cred}
	var specs []spec
	for _, p := range []string{filepath.Join(allowed, "list.txt"), "/nonexistent/x/../../" + allowed + "/list.txt", "/nonexistent/list.txt"} {
		s, err := lookup(link.Job{Name: "localfeed", Args: []string{"file://" + p}}, t.TempDir(), "", feeds)
		if err != nil || s.cred != cred || s.hangup != killOwn || s.env == nil || len(s.env) > 0 {
			t.Fatalf("%s: lookup = %+v, %v; want the reader, run with Core's credential and an empty environment", p, s, err)
		}
		specs = append(specs, s)
	}
	for _, s := range specs[1:] {
		if len(s.argv) != len(specs[0].argv) || s.argv[0] != specs[0].argv[0] || !slices.Equal(s.argv[3:], specs[0].argv[3:]) {
			t.Errorf("lookup argv %q and %q differ beyond the URL: the Outpost looked at the path", specs[0].argv, s.argv)
		}
	}
}

// As root, a path through a folder only root may search tells Core nothing: a name that exists there and one that does not
// are refused alike, as Core's own lookup would refuse both (#4783 review).
func TestTheLocalFeedJobRevealsNothingBehindAFolderCoreCannotSearch(t *testing.T) {
	_, uid, gid := coreAccount(t)
	if os.Getenv(stagedTestEnv) == "" { // the reader is this program, and the go tool's own folder is root's alone: run a copy
		dir, err := os.MkdirTemp("", "localfeed")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		self, err := os.ReadFile(os.Args[0])
		if err != nil {
			t.Fatal(err)
		}
		put(t, filepath.Join(dir, "outpost.test"), string(self), 0o755)
		cmd := exec.Command(filepath.Join(dir, "outpost.test"), "-test.run=^"+t.Name()+"$", "-test.v")
		cmd.Env = append(os.Environ(), stagedTestEnv+"=1")
		if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "--- PASS: "+t.Name()) {
			t.Fatalf("the test in a copy Core's account can run: %v\n%s", err, out)
		}
		return
	}
	base, err := os.MkdirTemp("", "localfeed") // not t.TempDir(), whose own folder only root may search
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	allowed, private := filepath.Join(base, "jail"), filepath.Join(base, "private")
	for _, d := range []string{allowed, filepath.Join(private, "exists")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(private, 0o700); err != nil { // root's: Core may not search it
		t.Fatal(err)
	}
	writeFeed(t, filepath.Join(allowed, "list.txt"), "192.0.2.1\n")
	c := servingFeeds(t, localFeeds{dirs: []string{allowed}, cred: &syscall.Credential{Uid: uid, Gid: gid, NoSetGroups: true}})
	serve := func(p string) (link.Outcome, string) {
		ctrl, out := startOn(t, c, link.Job{Name: "localfeed", Args: []string{"file://" + p}})
		o := outcome(t, ctrl)
		got, _ := io.ReadAll(out)
		return o, strings.ReplaceAll(string(got), p, "PATH")
	}
	if o, got := serve(filepath.Join(allowed, "list.txt")); o.Exit != 0 || got != "192.0.2.1\n" {
		t.Fatalf("the feed itself: outcome %+v, served %q; want its bytes", o, got)
	}
	o1, got1 := serve(filepath.Join(private, "exists") + "/../../jail/list.txt")
	o2, got2 := serve(filepath.Join(private, "missing") + "/../../jail/list.txt")
	if o1 != o2 || got1 != got2 || o1.Exit == 0 {
		t.Errorf("a name behind root's folder: %+v %q; a missing one: %+v %q; want both refused alike", o1, got1, o2, got2)
	}
}

// The reader opens the file it checked (#4783 review): a leaf swapped between the check and the open, here for a symlink to a
// file outside the folders, is refused rather than read.
func TestTheLocalFeedReaderRefusesALeafSwappedAfterItsCheck(t *testing.T) {
	allowed, other := t.TempDir(), t.TempDir()
	feed := filepath.Join(allowed, "list.txt")
	writeFeed(t, feed, "192.0.2.1\n")
	writeFeed(t, filepath.Join(other, "outside.txt"), "outside\n")
	checkLeaf = func(p string) (os.FileInfo, error) {
		info, err := os.Lstat(p)
		if err := os.Remove(p); err != nil {
			t.Error(err)
		}
		if err := os.Symlink(filepath.Join(other, "outside.txt"), p); err != nil {
			t.Error(err)
		}
		return info, err
	}
	t.Cleanup(func() { checkLeaf = os.Lstat })
	var stdout, stderr strings.Builder
	if code := readLocalFeed([]string{"file://" + feed, allowed}, &stdout, &stderr); code != 1 || stdout.String() != "" {
		t.Errorf("exit %d, served %q (%s); want the swapped leaf refused", code, stdout.String(), stderr.String())
	}
}

// A leaf swapped for a FIFO between the check and the open is refused at once rather than waited on (#4783 review round 3).
func TestTheLocalFeedReaderRefusesAFIFOSwappedInAfterItsCheck(t *testing.T) {
	allowed := t.TempDir()
	feed := filepath.Join(allowed, "list.txt")
	writeFeed(t, feed, "192.0.2.1\n")
	checkLeaf = func(p string) (os.FileInfo, error) {
		info, err := os.Lstat(p)
		if err := os.Remove(p); err != nil {
			t.Error(err)
		}
		if err := syscall.Mkfifo(p, 0o644); err != nil {
			t.Error(err)
		}
		return info, err
	}
	t.Cleanup(func() { checkLeaf = os.Lstat })
	done := make(chan int, 1)
	go func() { done <- readLocalFeed([]string{"file://" + feed, allowed}, io.Discard, io.Discard) }()
	select {
	case code := <-done:
		if code != 1 {
			t.Errorf("exit %d, want the swapped leaf refused", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("STUCK: the reader waits on a FIFO swapped in after its check")
	}
}

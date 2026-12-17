package main

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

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
// file and a request that is no file:// URL are refused before anything runs, all with the same reason, so the refusal tells
// Core nothing about root's files.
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
	c := servingFeeds(t, localFeeds{dirs: []string{allowed}})
	for _, j := range []link.Job{
		{Name: "localfeed", Args: []string{"file://" + filepath.Join(other, "secret.txt")}},
		{Name: "localfeed", Args: []string{"file://" + filepath.Join(allowed, "escape.txt")}},
		{Name: "localfeed", Args: []string{"file://" + allowed + "/../" + filepath.Base(other) + "/secret.txt"}},
		{Name: "localfeed", Args: []string{"file://" + filepath.Join(allowed, "sub", "deeper.txt")}},
		{Name: "localfeed", Args: []string{"file://" + filepath.Join(allowed, "sub")}},
		{Name: "localfeed", Args: []string{"file://" + filepath.Join(allowed, "fifo")}},
		{Name: "localfeed", Args: []string{"file://" + filepath.Join(allowed, "missing.txt")}},
		{Name: "localfeed", Args: []string{"file://otherhost" + filepath.Join(other, "secret.txt")}},
		{Name: "localfeed", Args: []string{filepath.Join(other, "secret.txt")}},
		{Name: "localfeed", Args: []string{"http://192.0.2.1/list.txt"}},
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
	// one reason for every path refused: no answer tells a missing file from one outside the folders
	var reasons []string
	for _, p := range []string{filepath.Join(other, "secret.txt"), filepath.Join(allowed, "missing.txt"), "/nonexistent/x"} {
		ctrl, _ := startOn(t, c, link.Job{Name: "localfeed", Args: []string{"file://" + p}})
		reasons = append(reasons, strings.ReplaceAll(outcome(t, ctrl).Err, p, "PATH"))
	}
	if reasons[0] != reasons[1] || reasons[1] != reasons[2] {
		t.Errorf("refusals %q, want one reason for each", reasons)
	}
}

// The job reads with Core's own credential: the driver never hands Core a file Core could not read itself.
func TestTheLocalFeedJobReadsWithCoresCredential(t *testing.T) {
	allowed := t.TempDir()
	writeFeed(t, filepath.Join(allowed, "list.txt"), "192.0.2.1\n")
	cred := &syscall.Credential{Uid: 1500, Gid: 1500, Groups: []uint32{1500}}
	s, err := lookup(link.Job{Name: "localfeed", Args: []string{"file://" + filepath.Join(allowed, "list.txt")}}, t.TempDir(), "",
		localFeeds{dirs: []string{allowed}, cred: cred})
	if err != nil || s.cred != cred || s.hangup != killOwn {
		t.Errorf("lookup = %+v, %v; want the job run with Core's credential and killed on Core's hangup", s, err)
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

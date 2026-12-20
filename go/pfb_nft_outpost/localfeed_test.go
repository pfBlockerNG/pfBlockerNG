//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// feedOutpost runs the Outpost with args beside the flags it needs and returns a connection to it, as Core's.
func feedOutpost(t *testing.T, args ...string) *net.UnixConn {
	t.Helper()
	sockDir, err := os.MkdirTemp("", "nft") // short: a socket path is at most 107 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	jobs := filepath.Join(sockDir, "j")
	var stderr strings.Builder
	exit := make(chan int, 1)
	go func() {
		exit <- run(append([]string{"--jobs-socket", jobs, "--core-uid", strconv.Itoa(os.Getuid()), "--set-dir", t.TempDir()}, args...), &stderr)
	}()
	for deadline := time.Now().Add(readWait); ; time.Sleep(5 * time.Millisecond) {
		c, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: jobs, Net: "unixpacket"})
		if err == nil {
			t.Cleanup(func() { _ = c.Close() })
			return c
		}
		select {
		case code := <-exit:
			t.Fatalf("the Outpost with %q exited %d: %s", args, code, stderr.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("STUCK: the Outpost does not listen: %v", err)
		}
	}
}

// startFeed starts j on c with an empty stdin: its control channel, and the read ends of its stdout and stderr.
func startFeed(t *testing.T, c *net.UnixConn, j link.Job) (ctrl *net.UnixConn, stdout, stderr *os.File) {
	t.Helper()
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer outW.Close()
	errR, errW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer errW.Close()
	ctrl, err = link.Start(c, j, []*os.File{null, outW, errW})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ctrl.Close(); _ = outR.Close(); _ = errR.Close() })
	for _, f := range []*os.File{outR, errR} {
		if err := f.SetReadDeadline(time.Now().Add(readWait)); err != nil {
			t.Fatal(err)
		}
	}
	_ = ctrl.SetReadDeadline(time.Now().Add(readWait))
	return ctrl, outR, errR
}

// runFeed runs j on c to its end: its outcome and what it wrote.
func runFeed(t *testing.T, c *net.UnixConn, j link.Job) (o link.Outcome, stdout, stderr string) {
	t.Helper()
	ctrl, outR, errR := startFeed(t, c, j)
	out, err := io.ReadAll(outR)
	if err != nil {
		t.Fatalf("%+v: stdout: %v", j, err)
	}
	why, err := io.ReadAll(errR)
	if err != nil {
		t.Fatalf("%+v: stderr: %v", j, err)
	}
	if err := json.NewDecoder(ctrl).Decode(&o); err != nil {
		t.Fatalf("%+v: outcome: %v", j, err)
	}
	return o, string(out), string(why)
}

func writeFeed(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil { // whatever the umask
		t.Fatal(err)
	}
}

func feedJob(path string) link.Job {
	return link.Job{Name: "localfeed", Args: []string{"file://" + path}}
}

// The localfeed job (#5092) writes the bytes of a local feed that sits directly in one of the --feed-local-dir folders, a
// symlink that stays in one included, to the job's stdout.
func TestTheLocalFeedJobServesAFileDirectlyInAnAllowedFolder(t *testing.T) {
	first, second := t.TempDir(), t.TempDir()
	writeFeed(t, filepath.Join(first, "a.txt"), "192.0.2.1\n198.51.100.0/24\n", 0o644)
	writeFeed(t, filepath.Join(second, "b.txt"), "example.com\n", 0o644)
	if err := os.Symlink("b.txt", filepath.Join(second, "alias.txt")); err != nil {
		t.Fatal(err)
	}
	c := feedOutpost(t, "--feed-local-dir", first, "--feed-local-dir", second)
	for path, want := range map[string]string{filepath.Join(first, "a.txt"): "192.0.2.1\n198.51.100.0/24\n",
		filepath.Join(second, "b.txt"): "example.com\n", filepath.Join(second, "alias.txt"): "example.com\n"} {
		if o, got, why := runFeed(t, c, feedJob(path)); o != (link.Outcome{}) || got != want || why != "" {
			t.Errorf("%s: outcome %+v, served %q, stderr %q; want exit 0 and %q", path, o, got, why, want)
		}
	}
}

// A file outside the folders, one a symlink leaves them for, one below them, anything that is no regular file, and a file
// that not everyone may read, which the Outpost's own rights could open and Core's not, are refused with a reason.
func TestTheLocalFeedJobRefusesAnyOtherFileWithItsReason(t *testing.T) {
	allowed, other := t.TempDir(), t.TempDir()
	writeFeed(t, filepath.Join(other, "outside.txt"), "outside\n", 0o644)
	writeFeed(t, filepath.Join(allowed, "own.txt"), "the Outpost's own\n", 0o640)
	writeFeed(t, filepath.Join(allowed, "nogroup.txt"), "closed to its group, which may be Core's\n", 0o604)
	if err := os.Symlink(filepath.Join(other, "outside.txt"), filepath.Join(allowed, "escape.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(allowed, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFeed(t, filepath.Join(allowed, "sub", "deeper.txt"), "deeper\n", 0o644)
	if err := syscall.Mkfifo(filepath.Join(allowed, "fifo"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := feedOutpost(t, "--feed-local-dir", allowed)
	const folder, file = " is not in a folder a local feed may sit in, by the folder's configured path\n",
		" is not a regular file, directly in a folder a local feed may sit in, that everyone may read (as with mode 0644)\n"
	for path, why := range map[string]string{filepath.Join(other, "outside.txt"): folder, filepath.Join(allowed, "sub", "deeper.txt"): folder,
		filepath.Join(allowed, "own.txt"): file, filepath.Join(allowed, "nogroup.txt"): file,
		filepath.Join(allowed, "escape.txt"): file, filepath.Join(allowed, "sub"): file, filepath.Join(allowed, "fifo"): file, filepath.Join(allowed, "missing.txt"): file} {
		want := "file://" + path + why
		if o, got, why := runFeed(t, c, feedJob(path)); o != (link.Outcome{Exit: 1}) || got != "" || why != want {
			t.Errorf("%s: outcome %+v, served %q, stderr %q; want exit 1, nothing served and %q", path, o, got, why, want)
		}
	}
}

// A request that is not one URL is refused, and so is every one to an Outpost started without a folder.
func TestTheLocalFeedJobTakesOneURLAndNeedsAFolder(t *testing.T) {
	allowed := t.TempDir()
	feed := filepath.Join(allowed, "a.txt")
	writeFeed(t, feed, "192.0.2.1\n", 0o644)
	c := feedOutpost(t, "--feed-local-dir", allowed)
	for _, j := range []link.Job{{Name: "localfeed"}, {Name: "localfeed", Args: []string{"file://" + feed, "extra"}},
		{Name: "localfeed", Args: []string{"file://" + feed}, Env: []string{"PFB_X=1"}}} {
		if o, got, _ := runFeed(t, c, j); o.Exit != 126 || o.Err != "refused: the localfeed job takes one file:// URL" || got != "" {
			t.Errorf("%+v: outcome %+v, served %q; want it refused", j, o, got)
		}
	}
	ctrl, err := link.Start(c, feedJob(feed), nil) // no stdin, stdout and stderr
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	_ = ctrl.SetReadDeadline(time.Now().Add(readWait))
	var bare link.Outcome
	if err := json.NewDecoder(ctrl).Decode(&bare); err != nil || bare.Exit != 126 {
		t.Errorf("without descriptors: outcome %+v, %v; want it refused", bare, err)
	}
	if o, got, _ := runFeed(t, feedOutpost(t), feedJob(feed)); o.Exit != 126 || !strings.Contains(o.Err, "--feed-local-dir") || got != "" {
		t.Errorf("without a folder: outcome %+v, served %q; want it refused, naming the flag", o, got)
	}
}

// A slow feed holds back no other request of the connection; the job ends when Core hangs up, as an abandoned download does.
// The feed here never ends by itself.
func TestTheLocalFeedJobEndsWhenCoreHangsUp(t *testing.T) {
	allowed := t.TempDir()
	feed := filepath.Join(allowed, "endless.txt")
	writeFeed(t, feed, "", 0o644)
	if err := os.Truncate(feed, 1<<42); err != nil { // sparse
		t.Fatal(err)
	}
	writeFeed(t, filepath.Join(allowed, "short.txt"), "192.0.2.1\n", 0o644)
	c := feedOutpost(t, "--feed-local-dir", allowed)
	ctrl, stdout, _ := startFeed(t, c, feedJob(feed))
	if _, err := io.ReadFull(stdout, make([]byte, 1<<20)); err != nil {
		t.Fatalf("the feed's start: %v", err)
	}
	if o, got, _ := runFeed(t, c, feedJob(filepath.Join(allowed, "short.txt"))); o.Exit != 0 || got != "192.0.2.1\n" {
		t.Errorf("a second feed beside it: outcome %+v, served %q; want its bytes", o, got)
	}
	if err := ctrl.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, stdout); errors.Is(err, os.ErrDeadlineExceeded) {
		t.Error("the job still serves the feed after Core hung up")
	} else if err != nil {
		t.Error(err)
	}
}

// A folder that is no absolute path is a usage error.
func TestAFeedFolderIsAnAbsolutePath(t *testing.T) {
	dir := t.TempDir()
	var stderr strings.Builder
	if got := run([]string{"--jobs-socket", dir + "/none/j", "--core-uid", "1000", "--set-dir", dir, "--feed-local-dir", "feeds"}, &stderr); got != 2 ||
		!strings.Contains(stderr.String(), "--feed-local-dir") || strings.Contains(stderr.String(), "not defined") {
		t.Errorf("exit %d, %q; want a usage error that names the flag", got, stderr.String())
	}
}

// A URL whose folder is not written as a configured one is refused before anything is looked up, so the answer never tells
// whether a name exists in a folder that the Outpost may search and Core may not: not through "..", nor through a symlink.
func TestTheLocalFeedJobDoesNotTellWhatAnotherFolderHolds(t *testing.T) {
	base := t.TempDir()
	allowed := filepath.Join(base, "feeds")
	for _, d := range []string{allowed, filepath.Join(base, "private", "exists")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeFeed(t, filepath.Join(allowed, "a..b.txt"), "192.0.2.1\n", 0o644)
	if err := os.Symlink(allowed, filepath.Join(base, "private", "current")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(base+"/private/exists/../../feeds/a..b.txt", filepath.Join(base, "link.txt")); err != nil {
		t.Fatal(err)
	}
	c := feedOutpost(t, "--feed-local-dir", allowed+"/")
	for _, path := range []string{"/private/exists/../../feeds/a..b.txt", "/private/missing/../../feeds/a..b.txt",
		"/private/exists/%2e%2e/%2e%2e/feeds/a..b.txt", "/private/current/a..b.txt", "/link.txt"} {
		want := "file://" + base + path + " is not in a folder a local feed may sit in, by the folder's configured path\n"
		if o, got, why := runFeed(t, c, feedJob(base+path)); o.Exit != 1 || got != "" || why != want {
			t.Errorf("%s: outcome %+v, served %q, stderr %q; want %q", path, o, got, why, want)
		}
	}
	if o, got, why := runFeed(t, c, feedJob(filepath.Join(allowed, "a..b.txt"))); o.Exit != 0 || got != "192.0.2.1\n" {
		t.Errorf("a name with two dots: outcome %+v, served %q, stderr %q; want its bytes", o, got, why)
	}
}

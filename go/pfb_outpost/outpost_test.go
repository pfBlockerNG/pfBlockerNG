package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

const watchdog = 30 * time.Second

// The test binary doubles as a fake Core: run as the Outpost's child with this variable set, it serves the link and
// answers each request with the uid it was handed and its own pid.
const fakeCoreEnv = "PFB_OUTPOST_TEST_FAKE_CORE"

// With outpostEnv set it is the Outpost itself, a process a test can KILL; fakeCoreEnv "starting" makes its Core one that
// never reaches its link, as Core still loading settings or booting pfB-DNS.
const outpostEnv = "PFB_OUTPOST_TEST_OUTPOST"

// readerSentinelEnv, set in the test process, must not reach the localfeed job's reader.
const readerSentinelEnv = "PFB_OUTPOST_TEST_READER_SENTINEL"

func TestMain(m *testing.M) {
	isCore := len(os.Args) > 1 && os.Args[1] == "--link-fd" // Core inherits the Outpost's environment
	switch {
	case len(os.Args) > 1 && os.Args[1] == readLocalFeedArg: // the localfeed job's reader: the Outpost's own program
		if os.Getenv(readerSentinelEnv) != "" { // the reader runs with an empty environment, never the Outpost's
			fmt.Fprintln(os.Stderr, "the reader inherited the Outpost's environment")
			os.Exit(3)
		}
		main()
	case os.Getenv(outpostEnv) == "1" && !isCore:
		main()
	case os.Getenv(fakeCoreEnv) == "starting":
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM)
		<-sig
		os.Exit(0)
	case os.Getenv(fakeCoreEnv) == "1" && len(os.Args) > 1 && os.Args[1] == workerArg:
		os.Exit(fakeWorker())
	case os.Getenv(fakeCoreEnv) == "1":
		os.Exit(fakeCore(os.Args[1:]))
	}
	os.Exit(m.Run())
}

var accepted atomic.Int64 // in the fake Core: no use in the test process

func fakeCore(args []string) int {
	if len(args) > 0 && args[0] == "--move-earlier" {
		return fakeMoveEarlier(args[1:])
	}
	if len(args) < 4 || args[0] != "--link-fd" || args[2] != "--jobs-fd" {
		fmt.Fprintf(os.Stderr, "fake core: args %q\n", args)
		return 2
	}
	fd, _ := strconv.Atoi(args[1])
	jobFD, _ := strconv.Atoi(args[3]) // Core's end for its own job requests and its workers'
	syscall.CloseOnExec(jobFD)
	jobLink := os.NewFile(uintptr(jobFD), "jobs")
	done := make(chan struct{})
	var once sync.Once
	ln, err := link.Listen(os.NewFile(uintptr(fd), "link"), func() { once.Do(func() { close(done) }) })
	if err != nil {
		fmt.Fprintln(os.Stderr, "fake core:", err)
		return 1
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uid := r.Context().Value(uidKey{}).(uint32)
		switch r.URL.Path {
		case "/v1/Stream": // a sized body, as Core streams a log file: Go flushes only a chunked one on its own
			w.Header().Set("Content-Length", "24")
			for i := range 3 {
				fmt.Fprintf(w, "chunk %d\n", i)
				w.(http.Flusher).Flush()
				time.Sleep(300 * time.Millisecond)
			}
		case "/v1/Refuse": // as Core refuses a caller: at once, the body unread
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprintln(w, "refused")
		case "/v1/Job": // Core asks the Outpost for a job no table holds
			fmt.Fprintln(w, askJob(jobLink))
		case "/v1/Worker": // a worker that outlives this Core and asks for a job once the test says go
			cmd := exec.Command(os.Args[0], workerArg)
			cmd.ExtraFiles = []*os.File{jobLink}
			if err := cmd.Start(); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			go func() { _ = cmd.Wait() }()
		case "/v1/Creds": // whom Core runs as (#4229)
			groups, _ := os.Getgroups()
			fmt.Fprintf(w, "uid=%d euid=%d gid=%d egid=%d groups=%v\n", os.Getuid(), os.Geteuid(), os.Getgid(), os.Getegid(), groups)
		case "/v1/FirewallEvents": // what Core was sent, a call a line
			body, _ := io.ReadAll(r.Body)
			f, err := os.OpenFile(os.Getenv(fakeEventsEnv), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			defer f.Close()
			fmt.Fprintf(f, "%s\n", body)
		case "/v1/Args":
			fmt.Fprintf(w, "%q\n", args[4:])
		case "/v1/Empty": // an empty message on the job link, which reads as the last holder hanging up
			fmt.Fprintln(w, syscall.Sendmsg(jobFD, nil, nil, nil, 0))
		default:
			fmt.Fprintf(w, "uid=%d pid=%d conn=%d\n", uid, os.Getpid(), r.Context().Value(connKey{}).(int64))
		}
	}), ConnContext: func(ctx context.Context, c net.Conn) context.Context {
		ctx = context.WithValue(ctx, connKey{}, accepted.Add(1))
		return context.WithValue(ctx, uidKey{}, c.(*link.Conn).UID())
	}}
	go func() { _ = srv.Serve(ln) }()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM)
	select {
	case <-done:
	case <-sig:
	}
	_ = srv.Close()
	return 0
}

// fakeEventsEnv names the file a fake Core keeps its FirewallEvents calls in.
const fakeEventsEnv = "PFB_OUTPOST_TEST_EVENTS"

const workerArg = "--fake-worker"

// workerDir, set by a test, is where a fake worker waits for "go" and writes its job's outcome.
const workerDir = "PFB_OUTPOST_TEST_WORKER_DIR"

// askJob requests a job named nosuch over Core's end f and returns the Outpost's outcome, or why there is none.
func askJob(f *os.File) string {
	c, err := net.FileConn(f)
	if err != nil {
		return err.Error()
	}
	defer c.Close()
	null, err := os.Open(os.DevNull)
	if err != nil {
		return err.Error()
	}
	defer null.Close()
	ctrl, err := link.Start(c.(*net.UnixConn), link.Job{Name: "nosuch"}, []*os.File{null, null, null})
	if err != nil {
		return err.Error()
	}
	defer ctrl.Close()
	_ = ctrl.SetReadDeadline(time.Now().Add(5 * time.Second))
	var o link.Outcome
	if err := json.NewDecoder(ctrl).Decode(&o); err != nil {
		return "no outcome: " + err.Error()
	}
	b, _ := json.Marshal(o)
	return string(b)
}

func fakeWorker() int {
	dir := os.Getenv(workerDir)
	for {
		if _, err := os.Stat(filepath.Join(dir, "go")); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	return map[bool]int{true: 0, false: 1}[os.WriteFile(filepath.Join(dir, "outcome"), []byte(askJob(os.NewFile(3, "link"))), 0o644) == nil]
}

type uidKey struct{}

type connKey struct{}

type outpost struct {
	socket, pidfile string
	cancel          context.CancelFunc
	code            chan int
	stderr          *syncBuffer
}

func start(t *testing.T, coreArgs ...string) *outpost {
	t.Helper()
	return startDelayed(t, 50*time.Millisecond, coreArgs...)
}

// startDelayed runs the Outpost with Core restarted delay after it exits (set before the Outpost reads it).
func startDelayed(t *testing.T, delay time.Duration, coreArgs ...string) *outpost {
	t.Helper()
	return startWith(t, delay, nil, coreArgs...)
}

// exitedBefore are the flags of an Outpost whose Core exited a moment ago already, so its next exit waits out the delay.
func exitedBefore(t *testing.T) []string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "crashes")
	if err := (crashes{Exits: []int64{time.Now().Unix()}}).save(path); err != nil {
		t.Fatal(err)
	}
	return []string{"--crash-file", path}
}

// startWith is startDelayed with flags of the Outpost's own.
func startWith(t *testing.T, delay time.Duration, flags []string, coreArgs ...string) *outpost {
	t.Helper()
	o := newOutpost(t)
	o.run(t, delay, flags, coreArgs...)
	waitFor(t, func() bool { _, err := os.Stat(o.pidfile); return err == nil })
	return o
}

// newOutpost is an Outpost that does not run yet, in a folder of its own.
func newOutpost(t *testing.T) *outpost {
	t.Helper()
	dir, err := os.MkdirTemp("", "outpost") // short: a socket path has a length limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return &outpost{socket: filepath.Join(dir, "run", "api.sock"), pidfile: filepath.Join(dir, "core.pid"), code: make(chan int, 1), stderr: &syncBuffer{}}
}

// run runs the Outpost until the test ends.
func (o *outpost) run(t *testing.T, delay time.Duration, flags []string, coreArgs ...string) {
	t.Helper()
	t.Setenv(fakeCoreEnv, "1")
	restartDelay = delay
	var ctx context.Context
	ctx, o.cancel = context.WithCancel(context.Background())
	args := append([]string{"--socket", o.socket, "--core", os.Args[0], "--core-pidfile", o.pidfile}, flags...)
	args = append(append(args, "--"), coreArgs...)
	go func() { o.code <- run(ctx, args, o.stderr) }()
	t.Cleanup(func() {
		o.cancel()
		select {
		case <-o.code:
		case <-time.After(watchdog):
			t.Error("STUCK: the Outpost did not stop")
		}
	})
}

func (o *outpost) post(t *testing.T, method string) (int, string) {
	t.Helper()
	client := &http.Client{Timeout: watchdog, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", o.socket)
		}}}
	resp, err := client.Post("http://pfb-core/v1/"+method, "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func (o *outpost) corePID(t *testing.T) int {
	t.Helper()
	o.waitCore(t) // a Core that answers may not have its pid file yet (#5980)
	b, err := os.ReadFile(o.pidfile)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatalf("pidfile %q: %v", b, err)
	}
	return pid
}

func TestACallReachesCoreWithTheCallersUID(t *testing.T) {
	o := start(t)
	status, body := o.post(t, "GetVersion")
	want := fmt.Sprintf("uid=%d pid=%d ", os.Getuid(), o.corePID(t))
	if status != http.StatusOK || !strings.HasPrefix(body, want) {
		t.Errorf("call = %d %q, want 200 %q...", status, body, want)
	}
}

// fakePeers makes the Outpost read a caller's uid from the name its client bound ("uid-N.tag"; "unreadable" fails), so
// callers of many uids need no root. The test restores the real reader.
func fakePeers(t *testing.T) {
	t.Helper()
	real := peerUID
	t.Cleanup(func() { peerUID = real })
	peerUID = func(c *net.UnixConn) (uint32, error) {
		name := filepath.Base(c.RemoteAddr().String())
		if rest, ok := strings.CutPrefix(name, "uid-"); ok {
			uid, _, _ := strings.Cut(rest, ".")
			n, err := strconv.ParseUint(uid, 10, 32)
			return uint32(n), err
		}
		return 0, errors.New("unreadable credential")
	}
}

// call calls method from a client socket bound to name, which fakePeers reads as the caller's credential.
func (o *outpost) call(method, name string) (int, string, error) {
	local := filepath.Join(filepath.Dir(o.pidfile), name)
	client := &http.Client{Timeout: watchdog, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			_ = os.Remove(local)
			d := net.Dialer{LocalAddr: &net.UnixAddr{Name: local, Net: "unix"}}
			return d.DialContext(ctx, "unix", o.socket)
		}}}
	resp, err := client.Post("http://pfb-core/v1/"+method, "application/json", strings.NewReader(`{}`))
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), nil
}

func TestConcurrentCallersOfDifferentUIDsEachReachCoreAsThemselves(t *testing.T) {
	fakePeers(t)
	o := start(t)
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			uid := 1000 + i%2*500 // two callers, interleaved
			status, body, err := o.call("GetVersion", fmt.Sprintf("uid-%d.%d", uid, i))
			if err != nil || status != http.StatusOK || !strings.HasPrefix(body, fmt.Sprintf("uid=%d ", uid)) {
				t.Errorf("caller %d = %d %q %v, want Core to see uid %d", i, status, body, err, uid)
			}
		}()
	}
	wg.Wait()
	if t.Failed() {
		t.Logf("Outpost log:\n%s", o.stderr.String())
	}
}

func TestACallerWhoseCredentialCannotBeReadIsRefusedAndNeverReachesCore(t *testing.T) {
	fakePeers(t)
	o := start(t)
	status, body, err := o.call("GetVersion", "unreadable")
	if err != nil || status != http.StatusUnauthorized || !strings.Contains(body, `"code":"unauthenticated"`) {
		t.Errorf("call = %d %q %v, want 401 unauthenticated", status, body, err)
	}
	if _, body, _ := o.call("GetVersion", "uid-0.next"); !strings.Contains(body, " conn=1\n") {
		t.Errorf("the refused caller reached Core: the next call is %q, want Core's first connection", body)
	}
}

// Core refuses a caller before reading its body and closes the connection; the Outpost's write of the body can then fail
// before it reads Core's answer. The refusal must reach every caller all the same.
func TestARefusalCoreSendsBeforeReadingTheBodyReachesEveryCaller(t *testing.T) {
	o := start(t)
	var wg sync.WaitGroup
	for g := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 50 {
				if status, body, err := o.call("Refuse", fmt.Sprintf("c%d.%d", g, i)); status != http.StatusUnauthorized || body != "refused\n" {
					t.Errorf("call = %d %q %v, want 401 %q", status, body, err, "refused\n")
				}
			}
		}()
	}
	wg.Wait()
	if t.Failed() {
		t.Logf("Outpost log:\n%s", o.stderr.String())
	}
}

func TestCoreGetsItsArgumentsAfterTheLinkFD(t *testing.T) {
	o := start(t, "--state-dir", "/x", "--allow-uid", "0")
	if _, body := o.post(t, "Args"); body != `["--state-dir" "/x" "--allow-uid" "0"]`+"\n" {
		t.Errorf("Core's arguments = %q", body)
	}
}

// Scenario (#5980): who waits for Core's pid file can call Core at once. The write of the pid file is held here, and Core answers
// meanwhile.
func TestCoreCanBeCalledBeforeItsPidFileIsThere(t *testing.T) {
	o := newOutpost(t)
	held := o.pidfile + ".tmp" // writePID's file: the open of a FIFO waits for its reader
	if err := syscall.Mkfifo(held, 0o600); err != nil {
		t.Fatal(err)
	}
	o.run(t, 50*time.Millisecond, nil)
	defer func() { // the Outpost's stop waits for the write
		f, err := os.OpenFile(held, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		waitFor(t, func() bool { _, err := os.Lstat(o.pidfile); return err == nil })
		_ = f.Close()
	}()
	waitFor(t, func() bool {
		status, _, err := o.call("GetVersion", "caller")
		return err == nil && status == http.StatusOK
	})
	if _, err := os.Lstat(o.pidfile); err == nil {
		t.Error("the pid file is there: its write was not held")
	}
}

func TestTheSocketIsTheOutpostsAndPrivate(t *testing.T) {
	o := start(t)
	info, err := os.Lstat(o.socket)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o600 {
		t.Errorf("socket = %v, %v; want a 0600 socket", info, err)
	}
	if dir, err := os.Lstat(filepath.Dir(o.socket)); err != nil || dir.Mode().Perm() != 0o700 {
		t.Errorf("socket's folder = %v, %v; want 0700", dir, err)
	}
}

func TestEveryRequestIsItsOwnHandover(t *testing.T) {
	o := start(t)
	seen := map[string]bool{}
	for range 4 {
		_, body := o.post(t, "GetVersion")
		c := strings.TrimSpace(body[strings.Index(body, "conn="):])
		if seen[c] {
			t.Errorf("two requests shared Core's connection %s: an identity handed over once would serve another caller", c)
		}
		seen[c] = true
	}
}

func TestADeadCoreIsRestartedAndServesAgain(t *testing.T) {
	o := start(t)
	first := o.corePID(t)
	if err := syscall.Kill(first, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		b, err := os.ReadFile(o.pidfile)
		return err == nil && strings.TrimSpace(string(b)) != strconv.Itoa(first) && len(bytes.TrimSpace(b)) > 0
	})
	if status, body := o.post(t, "GetVersion"); status != http.StatusOK || !strings.Contains(body, fmt.Sprintf("pid=%d ", o.corePID(t))) {
		t.Errorf("call after the restart = %d %q", status, body)
	}
}

// PHP reads a call that gets no answer as Core unreachable (status 0), as when the socket was missing.
func TestACallWhileCoreIsDownGetsNoAnswer(t *testing.T) {
	o := startWith(t, time.Hour, exitedBefore(t))
	pid := o.corePID(t)
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { _, err := os.Stat(o.pidfile); return errors.Is(err, os.ErrNotExist) })
	client := &http.Client{Timeout: watchdog, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", o.socket)
		}}}
	resp, err := client.Post("http://pfb-core/v1/GetVersion", "application/json", strings.NewReader(`{}`))
	if err == nil {
		resp.Body.Close()
		t.Fatalf("call with no Core got %d, want the connection closed unanswered", resp.StatusCode)
	}
	var op *net.OpError
	if ne, ok := err.(net.Error); ok && ne.Timeout() || errors.As(err, &op) && op.Op == "dial" {
		t.Fatalf("call with no Core: %v, want the connection accepted and closed unanswered", err)
	}
}

func TestAStreamedBodyArrivesAsCoreWritesIt(t *testing.T) {
	o := start(t)
	conn, err := net.Dial("unix", o.socket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(watchdog))
	began := time.Now()
	fmt.Fprint(conn, "POST /v1/Stream HTTP/1.1\r\nHost: pfb-core\r\nContent-Length: 2\r\n\r\n{}")
	r := bufio.NewReader(conn)
	resp, err := http.ReadResponse(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	line, err := bufio.NewReader(resp.Body).ReadString('\n')
	if err != nil || line != "chunk 0\n" {
		t.Fatalf("first line = %q, %v", line, err)
	}
	if waited := time.Since(began); waited > 500*time.Millisecond {
		t.Errorf("the first chunk took %v: the Outpost held it until the body ended", waited)
	}
}

func TestStoppingTheOutpostStopsCoreAndRemovesItsFiles(t *testing.T) {
	o := start(t)
	pid := o.corePID(t)
	o.cancel()
	select {
	case code := <-o.code:
		o.code <- code // the cleanup reads it too
		if code != 0 {
			t.Errorf("run = %d, want 0; stderr:\n%s", code, o.stderr.String())
		}
	case <-time.After(watchdog):
		t.Fatal("STUCK: the Outpost did not stop")
	}
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Errorf("Core (pid %d) still runs after the Outpost stopped: %v", pid, err)
	}
	for _, p := range []string{o.socket, o.pidfile} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s left behind: %v", p, err)
		}
	}
}

func TestASharedSocketFolderIsRefusedNotChmodded(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second) // a run that took the folder stops here
	defer cancel()
	var stderr syncBuffer
	code := run(ctx, []string{"--socket", filepath.Join(dir, "api.sock"), "--core", "/x/c", "--core-pidfile", "/x/p", "--"}, &stderr)
	if code != 1 {
		t.Errorf("run = %d, want 1; stderr: %s", code, stderr.String())
	}
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o755 {
		t.Errorf("the shared folder's mode became %v (%v), want 0755 untouched", info.Mode().Perm(), err)
	}
}

// Only Linux and FreeBSD have a parent-death signal (pdeathsig.go); elsewhere a Core that reads no link outlives the Outpost.
func TestACoreStillStartingStopsWhenTheOutpostIsKilled(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "freebsd" {
		t.Skip("no parent-death signal on " + runtime.GOOS)
	}
	dir, err := os.MkdirTemp("", "outpost")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	pidfile := filepath.Join(dir, "core.pid")
	cmd := exec.Command(os.Args[0], "--socket", filepath.Join(dir, "run", "api.sock"), "--core", os.Args[0], "--core-pidfile", pidfile, "--")
	cmd.Env = append(os.Environ(), outpostEnv+"=1", fakeCoreEnv+"=starting")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	var core int
	waitFor(t, func() bool {
		b, err := os.ReadFile(pidfile)
		core, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		return err == nil && core > 0
	})
	t.Cleanup(func() {
		if t.Failed() { // a passing Core is gone, and its pid may be another process's by now
			_ = syscall.Kill(core, syscall.SIGKILL)
		}
	})
	time.Sleep(100 * time.Millisecond)
	if !running(core) {
		t.Fatalf("Core (pid %d) stopped while the Outpost runs", core)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	deadline := time.Now().Add(5 * time.Second)
	for running(core) {
		if time.Now().After(deadline) {
			t.Fatalf("Core (pid %d) still runs 5 s after the Outpost was KILLed: it holds the state lock and DNS ports from the next Core", core)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// running is whether pid is a live process: a zombie no reaper has collected yet (an orphaned Core in a container whose
// init does not reap) has exited too.
func running(pid int) bool {
	if syscall.Kill(pid, 0) != nil {
		return false
	}
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid)) // Linux; elsewhere the signal check stands alone
	if err != nil {
		return true
	}
	state := string(stat[strings.LastIndex(string(stat), ") ")+2:]) // the name in parentheses may hold ") " itself
	return !strings.HasPrefix(state, "Z")
}

func TestCoresJobRequestsAreAnsweredOnItsLink(t *testing.T) {
	o := start(t)
	if _, body := o.post(t, "Job"); !strings.Contains(body, `"exit":126`) || !strings.Contains(body, "nosuch") {
		t.Errorf("Core's request for a job no table holds got %q, want the Outpost's refusal", body)
	}
}

// Only Core holds its end of the API link: whatever happens on the job link, which its workers share, leaves the API serving.
func TestAnEmptyMessageOnTheJobLinkLeavesTheAPIServing(t *testing.T) {
	o := start(t)
	if _, body := o.post(t, "Empty"); body != "<nil>\n" {
		t.Fatalf("sending the empty message: %q", body)
	}
	if status, body := o.post(t, "GetVersion"); status != http.StatusOK || !strings.HasPrefix(body, "uid=") {
		t.Errorf("the next call got %d %q, want Core's answer", status, body)
	}
}

// An Update's worker holds a copy of Core's end and outlives a Core restart; the apply it starts must still reach the Outpost.
func TestAWorkerOfAnEarlierCoreStillReachesTheOutpost(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(workerDir, dir)
	t.Cleanup(func() { _ = os.WriteFile(filepath.Join(dir, "go"), nil, 0o644) }) // a worker never left waiting
	o := start(t)
	if status, body := o.post(t, "Worker"); status != http.StatusOK {
		t.Fatalf("starting the worker: %d %q", status, body)
	}
	first := o.corePID(t)
	if err := syscall.Kill(first, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		b, err := os.ReadFile(o.pidfile)
		return err == nil && strings.TrimSpace(string(b)) != strconv.Itoa(first) && len(bytes.TrimSpace(b)) > 0
	})
	if err := os.WriteFile(filepath.Join(dir, "go"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	var got []byte
	waitFor(t, func() bool {
		b, err := os.ReadFile(filepath.Join(dir, "outcome"))
		got = b
		return err == nil && len(b) > 0
	})
	if !strings.Contains(string(got), `"exit":126`) {
		t.Errorf("the worker's request after Core restarted got %q, want the Outpost's answer", got)
	}
}

func TestTheOutpostNeedsItsFlagsAndCoresArguments(t *testing.T) {
	for _, args := range [][]string{nil, {"--socket", "/x/s", "--core", "/x/c"}, {"--socket", "/x/s", "--core-pidfile", "/x/p", "--"}} {
		var stderr bytes.Buffer
		if code := run(context.Background(), args, &stderr); code != 2 || !strings.Contains(stderr.String(), "usage") {
			t.Errorf("run(%q) = %d %q, want 2 and the usage", args, code, stderr.String())
		}
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(watchdog)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("STUCK: condition not reached within the %v watchdog", watchdog)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// Scenario (#4451): an Update worker outlives a Core that keeps exiting. Once safe mode starts, the Outpost answers no job the
// worker asks for: no apply, settings write or hook runs.
func TestAWorkerOfACoreThatCrashLoopedGetsNoJobOnceSafeModeStarts(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(workerDir, dir)
	t.Cleanup(func() { _ = os.WriteFile(filepath.Join(dir, "go"), nil, 0o644) }) // a worker never left waiting
	o := start(t)
	if status, body := o.post(t, "Worker"); status != http.StatusOK {
		t.Fatalf("starting the worker: %d %q", status, body)
	}
	for i := range 5 {
		pid := o.corePID(t)
		if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
			t.Fatal(err)
		}
		if i < 4 {
			waitFor(t, func() bool {
				b, err := os.ReadFile(o.pidfile)
				return err == nil && strings.TrimSpace(string(b)) != strconv.Itoa(pid) && len(bytes.TrimSpace(b)) > 0
			})
		}
	}
	waitFor(t, func() bool { return strings.Contains(o.stderr.String(), "safe mode") })
	if err := os.WriteFile(filepath.Join(dir, "go"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	var got []byte
	waitFor(t, func() bool {
		b, err := os.ReadFile(filepath.Join(dir, "outcome"))
		got = b
		return err == nil && len(b) > 0
	})
	if strings.Contains(string(got), `"exit"`) {
		t.Errorf("the worker's request in safe mode got %q, want no answer from the Outpost", got)
	}
}

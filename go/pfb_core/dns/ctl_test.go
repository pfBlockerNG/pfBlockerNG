package dns

import (
	"bufio"
	"errors"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// The control socket is how root reads the gateway's applied status: a Unix stream socket in a root-only directory. One
// message per connection, the 4 bytes FF FF FF FA, answered with the status; anything else with `error: <reason>`. Whoever
// is not root, by the kernel's credential of the peer, is closed on without a byte read from it.

// shortTempDir is a directory with a path short enough for a Unix socket in it (108 bytes on Linux, 104 on FreeBSD):
// t.TempDir carries the test's name.
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ctl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// statusRequest is the one message the control socket answers.
var statusRequest = []byte{0xff, 0xff, 0xff, 0xfa}

type ctlRig struct {
	r       *rig
	c       *ctlServer
	path    string
	handled chan *net.UnixConn // the server's end of each connection it has taken up, in order

	peer    atomic.Uint32 // the uid the credential of the next peer says; ctlUID, the one allowed, unless a test changes it
	peerErr atomic.Bool   // the credential cannot be read
}

// newCtlRig is a control socket of a gateway with no TLS transport; its peers are root unless a test says otherwise. Options
// set what the server reads while it runs, so they go in before it starts.
func newCtlRig(t *testing.T, options ...func(*ctlServer)) *ctlRig {
	t.Helper()
	r := newRig(t, rigConfig{acl: aclMixed})
	path := filepath.Join(shortTempDir(t), "run", "ctl.sock")
	c, err := bindCtl(path, nil, r.logs.logf)
	if err != nil {
		t.Fatalf("bindCtl: %v", err)
	}
	k := &ctlRig{r: r, c: c, path: path, handled: make(chan *net.UnixConn, 16)}
	k.peer.Store(ctlUID)
	c.peerUID = func(conn *net.UnixConn) (uint32, error) {
		select { // the server's end of each connection, as it takes it up: a test can end the connection's deadline itself
		case k.handled <- conn:
		default:
		}
		if k.peerErr.Load() {
			return 0, syscall.ENOTSUP
		}
		return k.peer.Load(), nil
	}
	for _, option := range options {
		option(c)
	}
	c.serve(r.g)
	return k
}

func withDeadline(d time.Duration) func(*ctlServer) { return func(c *ctlServer) { c.deadline = d } }

func dialCtl(t *testing.T, path string) *net.UnixConn {
	t.Helper()
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatalf("dial %s: %v", path, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// ctlReply is what the server sent before it closed (empty when it closed with nothing to say).
func ctlReply(t *testing.T, c *net.UnixConn) string {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(watchdog))
	line, err := bufio.NewReader(c).ReadString('\n')
	if errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("STUCK/ENVIRONMENT: the control socket neither replied nor closed within the watchdog (read so far: %q)", line)
	}
	if err != nil && !isClosed(err) {
		t.Fatalf("reading the control socket's reply: %q, %v", line, err)
	}
	return strings.TrimRight(line, "\n")
}

// ask sends the status request and returns the first line of the reply: the status, or "" when the server closed unread.
func (k *ctlRig) ask(t *testing.T) string {
	t.Helper()
	c := dialCtl(t, k.path)
	_, _ = c.Write(statusRequest) // a server that refuses the peer has closed already: the reply is what tells
	return ctlReply(t, c)
}

// isStatus is whether a reply is the status.
func isStatus(reply string) bool { return strings.HasPrefix(reply, `{"version":1,`) }

func (k *ctlRig) logsAbout(what string) int { return strings.Count(k.r.logs.joined(), what) }

// Anyone but root: not read, not answered, not logged by name; one line per burst of them.
func TestAPeerThatIsNotRootIsClosedOnUnreadAndLoggedOncePerBurst(t *testing.T) {
	k := newCtlRig(t)
	k.peer.Store(ctlUID + 1001)
	for range 3 {
		if got := k.ask(t); got != "" {
			t.Fatalf("a peer that is not root got the reply %q, want none", got)
		}
	}
	if n := k.logsAbout("control socket: refused"); n != 1 {
		t.Fatalf("three refusals in one burst must log once, got %d lines: %s", n, k.r.logs.joined())
	}
	if !strings.Contains(k.r.logs.joined(), strconv.Itoa(int(ctlUID+1001))) {
		t.Fatalf("the refusal must name the uid: %s", k.r.logs.joined())
	}

	// A request from root ends the burst: the next refusal is a burst of its own
	k.peer.Store(ctlUID)
	if got := k.ask(t); !isStatus(got) {
		t.Fatalf("root's request got %q, want the status", got)
	}
	k.peer.Store(ctlUID + 1001)
	if got := k.ask(t); got != "" {
		t.Fatalf("a peer that is not root got the reply %q, want none", got)
	}
	if n := k.logsAbout("control socket: refused"); n != 2 {
		t.Fatalf("a refusal after a root request is a new burst: want 2 lines, got %d: %s", n, k.r.logs.joined())
	}
}

// A credential that cannot be read is no credential: closed on, like a peer that is not root.
func TestAPeerWhoseCredentialCannotBeReadIsRefused(t *testing.T) {
	k := newCtlRig(t)
	k.peerErr.Store(true)
	if got := k.ask(t); got != "" {
		t.Fatalf("got the reply %q, want none", got)
	}
	if k.logsAbout("control socket: refused") != 1 {
		t.Fatalf("the refusal must be logged: %s", k.r.logs.joined())
	}
}

// A client that sends part of its message, or nothing, is cut off at the deadline with an error. The deadline is a real,
// short one: its expiry is what the replies wait for, and nothing else rides it (a slow machine only delays the cut-off).
func TestASlowOrSilentClientIsCutOffAtTheDeadline(t *testing.T) {
	k := newCtlRig(t, withDeadline(100*time.Millisecond))

	short := dialCtl(t, k.path)
	if _, err := short.Write(statusRequest[:2]); err != nil {
		t.Fatal(err)
	}
	if reply := ctlReply(t, short); !strings.HasPrefix(reply, "error: ") {
		t.Fatalf("half a message: reply %q, want an error", reply)
	}
	silent := dialCtl(t, k.path)
	if reply := ctlReply(t, silent); !strings.HasPrefix(reply, "error: ") {
		t.Fatalf("a client that sent nothing: reply %q, want an error", reply)
	}
}

// A client that stalls in the middle of its message is cut off when its deadline ends, with an error, and the next client,
// whose whole message is already queued, is then served. The deadlines are an hour; the stalled client's is ended by the
// test, so nothing here waits for a timeout and no real deadline can cut the next client short. Not claimed: that the
// server handles one connection at a time. That is an absence, and nothing completes after which a server that handled
// the connections at once would certainly have shown itself.
func TestTheNextClientIsServedOnceAStalledOneIsCutOff(t *testing.T) {
	k := newCtlRig(t, withDeadline(time.Hour))

	stalled := dialCtl(t, k.path)
	if _, err := stalled.Write(statusRequest[:2]); err != nil {
		t.Fatal(err)
	}
	var held *net.UnixConn
	select {
	case held = <-k.handled: // the server's end of the stalled connection, whose deadline the test ends below
	case <-time.After(watchdog):
		t.Fatal("STUCK/ENVIRONMENT: the server never took up the stalled connection")
	}
	next := dialCtl(t, k.path)
	if _, err := next.Write(statusRequest); err != nil {
		t.Fatal(err)
	}

	_ = held.SetReadDeadline(time.Unix(1, 0)) // the stalled client's deadline expires
	if reply := ctlReply(t, stalled); !strings.HasPrefix(reply, "error: ") {
		t.Fatalf("the stalled client: reply %q, want an error", reply)
	}
	if got := ctlReply(t, next); !isStatus(got) {
		t.Fatalf("the next client got %q, want the status", got)
	}
}

func statOf(t *testing.T, path string) (os.FileInfo, *syscall.Stat_t) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info, info.Sys().(*syscall.Stat_t)
}

// The directory and the socket are made for root alone, whoever's umask: nothing else may even reach the socket.
func TestTheSocketAndItsDirectoryAreRootOnly(t *testing.T) {
	k := newCtlRig(t)
	dir, dst := statOf(t, filepath.Dir(k.path))
	if !dir.IsDir() || dir.Mode().Perm() != 0o700 || int(dst.Uid) != os.Geteuid() {
		t.Fatalf("directory: mode %v uid %d, want a directory 0700 owned by uid %d", dir.Mode(), dst.Uid, os.Geteuid())
	}
	sock, sst := statOf(t, k.path)
	if sock.Mode()&os.ModeSocket == 0 || sock.Mode().Perm() != 0o600 || int(sst.Uid) != os.Geteuid() {
		t.Fatalf("socket: mode %v uid %d, want a socket 0600 owned by uid %d", sock.Mode(), sst.Uid, os.Geteuid())
	}
}

// A directory that was left too open is closed again, one that is not ours is refused (its owner could replace the socket),
// and what an earlier gateway left at the path (a socket it could not remove after its drop) is replaced.
func TestTheDirectoryOfTheSocketIsMadePrivateOrRefused(t *testing.T) {
	logf := func(string, ...any) {}
	open := filepath.Join(shortTempDir(t), "open")
	if err := os.Mkdir(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o755); err != nil {
		t.Fatal(err)
	}
	c, err := bindCtl(filepath.Join(open, "ctl.sock"), nil, logf)
	if err != nil {
		t.Fatalf("a directory left open: %v", err)
	}
	_ = c.ln.Close()
	if info, _ := statOf(t, open); info.Mode().Perm() != 0o700 {
		t.Fatalf("the directory is %v, want it closed to 0700", info.Mode().Perm())
	}

	target := shortTempDir(t)
	link := filepath.Join(shortTempDir(t), "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if c, err := bindCtl(filepath.Join(link, "ctl.sock"), nil, logf); err == nil {
		_ = c.ln.Close()
		t.Fatal("a symlink where the directory goes was accepted")
	}

	file := filepath.Join(shortTempDir(t), "afile")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if c, err := bindCtl(filepath.Join(file, "ctl.sock"), nil, logf); err == nil {
		_ = c.ln.Close()
		t.Fatal("a file where the directory goes was accepted")
	}

	stale := filepath.Join(shortTempDir(t), "stale")
	first, err := bindCtl(filepath.Join(stale, "ctl.sock"), nil, logf)
	if err != nil {
		t.Fatal(err)
	}
	first.ln.SetUnlinkOnClose(false) // an earlier gateway that could not remove it after its drop
	_ = first.ln.Close()
	if _, err := os.Lstat(filepath.Join(stale, "ctl.sock")); err != nil {
		t.Fatalf("the stale socket was not left behind: %v", err)
	}
	second, err := bindCtl(filepath.Join(stale, "ctl.sock"), nil, logf)
	if err != nil {
		t.Fatalf("a stale socket must be replaced: %v", err)
	}
	_ = second.ln.Close()
}

// The stop of the gateway closes the socket: nothing connects afterwards.
func TestStoppingTheGatewayClosesTheControlSocket(t *testing.T) {
	k := newCtlRig(t)
	if got := k.ask(t); !isStatus(got) {
		t.Fatalf("before the stop: %q", got)
	}
	k.r.g.stop()
	if c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: k.path, Net: "unix"}); err == nil {
		_ = c.Close()
		t.Fatal("the control socket still accepts after stop()")
	}
}

// The kernel's credential of the peer, as the platform gives it: SO_PEERCRED on Linux, LOCAL_PEERCRED on FreeBSD.
func TestPeerUIDIsTheKernelsCredentialOfTheConnectingProcess(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "freebsd" {
		t.Skipf("no peer credential call for %s", runtime.GOOS)
	}
	dir := shortTempDir(t)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "s"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan *net.UnixConn, 1)
	go func() { c, _ := ln.AcceptUnix(); accepted <- c }()
	client := dialCtl(t, filepath.Join(dir, "s"))
	_ = client
	server := <-accepted
	defer server.Close()
	uid, err := peerUID(server)
	if err != nil || int(uid) != os.Geteuid() {
		t.Fatalf("peerUID = %d, %v; want %d, nil", uid, err, os.Geteuid())
	}
}

// The real thing, as root with a child that has given up root: the kernel says uid != 0 and the request is refused. The
// socket is opened to everyone here (a deployment never does) so that the child reaches the credential check, which is
// what is under test.
func TestARealProcessThatIsNotRootIsRefusedByTheKernelsCredential(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("a real setuid: needs root to switch user")
	}
	if _, err := user.Lookup("nobody"); err != nil {
		t.Skip("no user `nobody` to drop to")
	}
	dir := shortTempDir(t)
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	r := newRig(t, rigConfig{acl: aclMixed})
	path := filepath.Join(dir, "run", "ctl.sock")
	c, err := bindCtl(path, nil, r.logs.logf)
	if err != nil {
		t.Fatal(err)
	}
	c.serve(r.g) // the real credential call
	for _, p := range []struct {
		path string
		mode os.FileMode
	}{{filepath.Dir(path), 0o755}, {path, 0o666}} {
		if err := os.Chmod(p.path, p.mode); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.Command(os.Args[0], "--as-ctl-client", path, "nobody").CombinedOutput()
	if err != nil {
		t.Fatalf("the client: %v\n%s", err, out)
	}
	if got := strings.TrimSpace(string(out)); got != "refused" {
		t.Fatalf("a request by `nobody` ended with %q, want the connection closed with no reply", got)
	}
	if n := strings.Count(r.logs.joined(), "control socket: refused"); n != 1 {
		t.Fatalf("the refusal must be logged once, got %d: %s", n, r.logs.joined())
	}
}

// askAsUser is the test binary in its --as-ctl-client role: it gives up root, asks for the status and says what came back.
func askAsUser(sock, name string) int {
	acct, err := lookupAccount(name)
	if err != nil {
		os.Stdout.WriteString("lookup: " + err.Error() + "\n")
		return 1
	}
	if err := acct.drop(); err != nil {
		os.Stdout.WriteString("drop: " + err.Error() + "\n")
		return 1
	}
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		os.Stdout.WriteString("dial: " + err.Error() + "\n")
		return 1
	}
	defer c.Close()
	_, _ = c.Write(statusRequest)
	_ = c.SetReadDeadline(time.Now().Add(watchdog))
	line, err := bufio.NewReader(c).ReadString('\n')
	switch {
	case line != "":
		os.Stdout.WriteString("reply: " + strings.TrimSpace(line) + "\n")
	case isClosed(err):
		os.Stdout.WriteString("refused\n")
	default:
		os.Stdout.WriteString("read: " + err.Error() + "\n")
	}
	return 0
}

// A directory that someone else owns is refused, however it is moded: its owner could replace the socket in it. Root only,
// like every test that needs a second user.
func TestADirectoryOwnedByAnotherUserIsRefused(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("a second owner: needs root to chown")
	}
	nobody, err := user.Lookup("nobody")
	if err != nil {
		t.Skip("no user `nobody` to give the directory to")
	}
	dir := filepath.Join(shortTempDir(t), "theirs")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	uid, _ := strconv.Atoi(nobody.Uid)
	gid, _ := strconv.Atoi(nobody.Gid)
	if err := os.Chown(dir, uid, gid); err != nil {
		t.Fatal(err)
	}
	logf := func(string, ...any) {}
	c, err := bindCtl(filepath.Join(dir, "ctl.sock"), nil, logf)
	if err == nil {
		_ = c.ln.Close()
		t.Fatal("a directory owned by another user was accepted")
	}
	if !strings.Contains(err.Error(), "not owned by") {
		t.Fatalf("the refusal must say why: %v", err)
	}
}

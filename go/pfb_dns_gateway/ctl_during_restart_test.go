package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// issue #4308: a decider restart must not hold the control socket. A listener list, a certificate, an address table
// and a second restart are answered while one restart runs, and a query does not wait on the socket either.

func ctlAddrFrame(body []byte) []byte {
	b := binary.BigEndian.AppendUint32(nil, ctlAddrTable)
	b = binary.BigEndian.AppendUint32(b, uint32(len(body)))
	return append(b, body...)
}

func waitCtl(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(watchdog):
		t.Fatalf("STUCK/ENVIRONMENT: %s", what)
	}
}

// blockedRestart is a restart that has entered and waits. release lets it finish; the cleanup does too.
func blockedRestart(t *testing.T) (*ctlRig, func()) {
	t.Helper()
	entered := make(chan struct{})
	gate := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(gate) }) }
	t.Cleanup(release)
	var calls atomic.Int32
	k := newCtlRig(t, func(c *ctlServer) {
		c.listeners = &listenerSet{served: map[string]func(){}, refused: map[string]string{}}
		c.restart = func() error {
			if calls.Add(1) == 1 {
				close(entered)
			}
			<-gate
			return nil
		}
	})
	conn := dialCtl(t, k.path)
	_, _ = conn.Write(ctlRestartFrame)
	waitCtl(t, entered, "the restart did not start")
	return k, release
}

func Test4308RequestsThatDoNotRestartTheDeciderAreAnsweredWhileOneRuns(t *testing.T) {
	k, release := blockedRestart(t)
	defer release()

	list := dialCtl(t, k.path)
	_, _ = list.Write(liveList)
	if got := ctlReply(t, list); got != "ok" {
		t.Fatalf("listener list while a restart runs: reply %q, want ok", got)
	}

	if got := k.push(t, chainPEM(t, k.leaf(t))); got != "ok" {
		t.Fatalf("certificate while a restart runs: reply %q, want ok", got)
	}

	table := dialCtl(t, k.path)
	_, _ = table.Write(ctlAddrFrame(nil))
	if got := ctlReply(t, table); got != "ok" {
		t.Fatalf("address table while a restart runs: reply %q, want ok", got)
	}
}

func Test4308ASecondRestartWaitsForTheOneAlreadyRunning(t *testing.T) {
	var calls atomic.Int32
	entered := make(chan struct{})
	joined := make(chan struct{})
	gate := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(gate) }) }
	t.Cleanup(release)
	k := newCtlRig(t, func(c *ctlServer) {
		c.restart = func() error {
			if calls.Add(1) == 1 {
				close(entered)
			}
			<-gate
			return nil
		}
		var joinOnce sync.Once
		c.noteJoin = func() { joinOnce.Do(func() { close(joined) }) }
	})
	first := dialCtl(t, k.path)
	_, _ = first.Write(ctlRestartFrame)
	waitCtl(t, entered, "the restart did not start")

	second := dialCtl(t, k.path)
	_, _ = second.Write(ctlRestartFrame)
	waitCtl(t, joined, "the second restart did not join the one already running")
	if n := calls.Load(); n != 1 {
		t.Fatalf("restart calls = %d while the second waits, want 1", n)
	}
	release()
	if got := ctlReply(t, first); got != "ok" {
		t.Fatalf("first reply %q, want ok", got)
	}
	if got := ctlReply(t, second); got != "ok" {
		t.Fatalf("second reply %q, want ok", got)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("restart calls = %d, want 1", n)
	}
}

func Test4308ListenerChangesStayInAcceptOrder(t *testing.T) {
	var order atomic.Int32
	started := make(chan struct{})
	waiting := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	k := newCtlRig(t, func(c *ctlServer) {
		c.listeners = &listenerSet{served: map[string]func(){}, refused: map[string]string{}}
		c.verb = func() {
			n := order.Add(1)
			if n == 1 {
				close(started)
				<-release
			}
		}
		c.noteWait = func() { once.Do(func() { close(waiting) }) }
	})
	t.Cleanup(func() {
		once.Do(func() {})
		select {
		case <-release:
		default:
			close(release)
		}
	})

	first := dialCtl(t, k.path)
	_, _ = first.Write(liveList)
	waitCtl(t, started, "the first change did not run")
	second := dialCtl(t, k.path)
	_, _ = second.Write(liveList)
	waitCtl(t, waiting, "the second change was not waiting its turn")
	if n := order.Load(); n != 1 {
		t.Fatalf("changes that had run when the second started waiting: %d, want 1", n)
	}
	close(release)
	if got := ctlReply(t, first); got != "ok" {
		t.Fatalf("first reply %q, want ok", got)
	}
	if got := ctlReply(t, second); got != "ok" {
		t.Fatalf("second reply %q, want ok", got)
	}
	if n := order.Load(); n != 2 {
		t.Fatalf("changes that ran: %d, want 2, in order", n)
	}
}

func Test4308AConnectionPastTheCapIsClosedUnread(t *testing.T) {
	k := newCtlRig(t, withDeadline(time.Hour))
	held := make([]*net.UnixConn, ctlMaxConns)
	for i := range held {
		held[i] = dialCtl(t, k.path)
		select {
		case <-k.handled:
		case <-time.After(watchdog):
			t.Fatalf("connection %d was not taken up while another is held", i+1)
		}
	}
	extra := dialCtl(t, k.path)
	_ = extra.SetReadDeadline(time.Now().Add(watchdog))
	buf := make([]byte, 16)
	n, err := extra.Read(buf)
	if n != 0 || !isClosed(err) && err != io.EOF {
		t.Fatalf("a connection past %d: read %q, %v, want it closed with nothing", ctlMaxConns, buf[:n], err)
	}
	for _, c := range held {
		if _, werr := c.Write([]byte{0}); werr != nil {
			t.Fatalf("a connection inside the cap was closed: %v", werr)
		}
	}
}

func Test4308AQueryIsAnsweredWhileARestartRuns(t *testing.T) {
	k, release := blockedRestart(t)
	defer release()
	k.r.autoAnswer(echoAnswer)
	c := k.r.udpClient("")
	query := buildQuery(t, 0x4308, "during-restart.example.", true)
	if _, err := c.Write(query); err != nil {
		t.Fatal(err)
	}
	got := udpReply(t, c)
	want := echoAnswer(decidedQuery{wire: query})
	if !bytes.Equal(got, want) {
		t.Fatalf("query while a restart runs:\n got %x\nwant %x", got, want)
	}
}

func Test4308ShutdownReturnsWhileARestartWaitsForReady(t *testing.T) {
	pidfile := t.TempDir() + "/pid"
	t.Setenv("PFB_FAKE_PIDFILE", pidfile)
	modes := modeFile(t, "serve")
	srv, sock := startRestartRig(t, "from-file", func(c *config) { c.restartTimeout = time.Hour })
	waitForPid(t, pidfile)
	old := readPid(t, pidfile)
	writeMode(t, modes, "no-ready-hang")
	conn := dialCtl(t, sock)
	_, _ = conn.Write(ctlRestartFrame)
	eventually(t, "the new decider to write its pid", func() bool {
		b, err := os.ReadFile(pidfile)
		if err != nil || len(b) == 0 {
			return false
		}
		n, err := strconv.Atoi(string(b))
		return err == nil && n != old && n > 0
	})
	done := make(chan struct{})
	go func() {
		srv.shutdown()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(watchdog):
		t.Fatal("STUCK/ENVIRONMENT: shutdown did not return while a restart was waiting for READY")
	}
}

// A request that waits behind a silent client is read with a deadline of its own, not with what is left of it.
func Test4308AWaitingRequestKeepsItsWholeDeadline(t *testing.T) {
	k := newCtlRig(t, withDeadline(300*time.Millisecond))
	pem := chainPEM(t, k.leaf(t))
	silent := dialCtl(t, k.path)
	select {
	case <-k.handled:
	case <-time.After(watchdog):
		t.Fatal("the silent client was not taken up")
	}
	next := dialCtl(t, k.path)
	if _, err := next.Write(ctlFrame(pem)); err != nil {
		t.Fatal(err)
	}
	if reply := ctlReply(t, silent); !strings.HasPrefix(reply, "error: ") {
		t.Fatalf("the silent client: reply %q, want an error", reply)
	}
	if got := ctlReply(t, next); got != "ok" {
		t.Fatalf("the waiting client got %q, want ok", got)
	}
}

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// The control socket is how root reaches the gateway once the gateway no longer is root: a Unix stream socket in a
// directory only root can enter, bound before the privilege drop and kept after it, in every mode. One message per
// connection, starting with 4 bytes: FF FF FF FF (nothing after it) restarts the decider; FF FF FF FE adds and FF FF FF FD
// removes a listener, each followed by a 4-byte big-endian length (1 to 256) and `<kind> <host:port>`, an add carrying
// its sockets as SCM_RIGHTS (see listeners.go); FF FF FF FC (nothing after it) lists the listeners, lines then `ok`;
// FF FF FF FB replaces the address table (dnsname.go): a 4-byte big-endian length (0 to 64 KiB) and that many bytes of
// `\n`-separated lines, each `dns-name-answer LOCAL=ADDR[,ADDR]` or `ddr-doh-443 ADDR`, the whole body validated before any
// of it is taken;
// anything else is the big-endian length of the PEM that follows (the certificate, the CAs after it, the key), which
// replaces the TLS certificate. One reply line, `ok` or `error: <reason>`, except the list's (listeners.go).
// Whoever is not root, by the kernel's credential of the peer, is closed on without a byte read from it. Descriptors that
// come with anything but an add that is taken are closed.

const (
	defaultCtlSocket   = "/var/run/pfb_dns/ctl.sock"
	ctlMaxPEM          = 64 << 10 // a chain of a few certificates and a key are a few KiB
	ctlMaxListener     = 256      // `<kind> <host:port>`: the longest is 7 + 1 + 47 bytes
	ctlRestart         = 0xffffffff
	ctlAdd             = 0xfffffffe // above ctlMaxPEM, so that no certificate's length is one
	ctlRemove          = 0xfffffffd
	ctlList            = 0xfffffffc
	ctlAddrTable       = 0xfffffffb // above ctlMaxPEM too
	ctlMaxTable        = 64 << 10   // the address table: one line of `dns-name-answer LOCAL=ADDR[,ADDR]` is about 100 bytes
	ctlRightsRoom      = 8          // descriptors one read takes: an add carries 2
	defaultCtlDeadline = 5 * time.Second
	ctlMaxConns        = 8 // a restart keeps one; a connection past this is closed unread
)

// ctlUID is the only user whose pushes are taken. A test that runs the gateway as the user running the tests sets it.
var ctlUID uint32

type ctlServer struct {
	ln         *net.UnixListener
	path       string
	certs      *certStore // nil when no TLS transport is served: a push is refused
	logf       func(format string, args ...any)
	peerUID    func(*net.UnixConn) (uint32, error) // the kernel's credential of the peer; a test replaces it
	deadline   time.Duration                       // for reading the message, and again for writing the reply
	refusing   atomic.Bool                         // set when a burst of refusals is logged, cleared by the next push taken
	restart    func() error                        // the decider restart; start() sets it
	listeners  *listenerSet                        // what an add or remove changes; start() sets it. nil in a test of the PEM alone: no add or remove may be sent to it (a nil set would panic)
	names      *nameAnswers                        // what the address table verb replaces; start() sets it. nil: the gateway started without --dns-name
	ddr        *ddr                                // whose 443 set the verb replaces; start() sets it. nil: the gateway started without --ddr
	interfaces *atomic.Pointer[map[netip.Addr]string]
	turnMu     sync.Mutex
	turnCond   *sync.Cond
	turn       uint64 // the ticket whose request may change a listener, the certificate or the address table
	nextTurn   uint64
	flightMu   sync.Mutex
	flight     *ctlFlight // the restart already running, shared by a later restart request
	noteWait   func()     // a test: this request is waiting for an earlier one
	noteJoin   func()     // a test: this restart joined the one already running
	verb       func()     // a test: a request that does not restart the decider holds its turn
}

// ctlFlight is one decider restart. A later request waits on done and returns the same error.
type ctlFlight struct {
	done chan struct{}
	err  error
}

// bindCtl makes path's directory private to the user running the gateway (root), replaces what an earlier gateway left at
// path, and listens there: the directory 0700 and the socket 0600, so that nobody else can even connect.
func bindCtl(path string, certs *certStore, logf func(format string, args ...any)) (*ctlServer, error) {
	if err := privateDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(path); err == nil {
		if info.IsDir() {
			return nil, fmt.Errorf("control socket %s is a directory", path)
		}
		if err := os.Remove(path); err != nil { // an earlier gateway could not remove it after its privilege drop
			return nil, fmt.Errorf("cannot replace the old control socket: %w", err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("control socket %s: %w", path, reason(err))
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("cannot listen on the control socket: %w", reason(err))
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("cannot make the control socket private: %w", reason(err))
	}
	c := &ctlServer{ln: ln, path: path, certs: certs, logf: logf, peerUID: peerUID, deadline: defaultCtlDeadline}
	c.turnCond = sync.NewCond(&c.turnMu)
	return c, nil
}

// privateDir creates dir 0700 or checks the one that is there: a real directory of the user running the gateway, closed to
// 0700 when it was left open. A key must not go through a directory that someone else owns or can replace.
func privateDir(dir string) error {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("cannot create %s: %w", dir, reason(err))
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("%s: %w", dir, reason(err))
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s is not owned by the user running the gateway", dir)
	}
	if info.Mode().Perm() != 0o700 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("cannot make %s private: %w", dir, reason(err))
		}
	}
	return nil
}

// serve takes pushes until stop(). A restart does not hold the socket: requests that do not need the decider are
// answered while it runs. At most ctlMaxConns connections are in handle; one more is closed unread.
func (c *ctlServer) serve(g *gateway) {
	c.interfaces = &g.listenerInterfaces
	g.closeOnStop(func() { _ = c.ln.Close() })
	slots := make(chan struct{}, ctlMaxConns)
	var handlers sync.WaitGroup
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		defer handlers.Wait()
		for {
			conn, err := c.ln.AcceptUnix()
			if err != nil {
				if g.shuttingDown(err) {
					return
				}
				c.logf("control socket: accept: %v", err)
				g.pause()
				continue
			}
			select {
			case slots <- struct{}{}:
			default:
				_ = conn.Close()
				continue
			}
			ticket := c.takeTicket()
			handlers.Add(1)
			go func() {
				defer handlers.Done()
				defer func() { <-slots }()
				c.handle(conn, ticket)
			}()
		}
	}()
}

// takeTicket is the connection's place in the order the socket accepted it.
func (c *ctlServer) takeTicket() uint64 {
	c.turnMu.Lock()
	ticket := c.nextTurn
	c.nextTurn++
	c.turnMu.Unlock()
	return ticket
}

// acquireTurn waits until ticket is the one that may run, and says whether it had to wait. The wait does not hold turnMu
// across noteWait.
func (c *ctlServer) acquireTurn(ticket uint64) (waited bool) {
	c.turnMu.Lock()
	notified := false
	for c.turn != ticket {
		waited = true
		if !notified && c.noteWait != nil {
			notified = true
			fn := c.noteWait
			c.turnMu.Unlock()
			fn()
			c.turnMu.Lock()
			continue
		}
		c.turnCond.Wait()
	}
	c.turnMu.Unlock()
	return waited
}

// releaseTurn lets the next accepted request run. A second release of the same ticket does nothing.
func (c *ctlServer) releaseTurn(ticket uint64) {
	c.turnMu.Lock()
	if c.turn == ticket {
		c.turn++
		c.turnCond.Broadcast()
	}
	c.turnMu.Unlock()
}

// oneRestart runs the decider restart, or waits for the one a request already started and returns its error.
func (c *ctlServer) oneRestart() error {
	c.flightMu.Lock()
	if c.flight != nil {
		f := c.flight
		c.flightMu.Unlock()
		if c.noteJoin != nil {
			c.noteJoin()
		}
		<-f.done
		return f.err
	}
	f := &ctlFlight{done: make(chan struct{})}
	c.flight = f
	c.flightMu.Unlock()
	go func() {
		err := c.restart()
		c.flightMu.Lock()
		f.err = err
		if c.flight == f {
			c.flight = nil
		}
		c.flightMu.Unlock()
		close(f.done)
	}()
	<-f.done
	return f.err
}

func (c *ctlServer) handle(conn *net.UnixConn, ticket uint64) {
	defer conn.Close()
	released := false
	release := func() {
		if released {
			return
		}
		released = true
		c.releaseTurn(ticket)
	}
	defer release()
	_ = conn.SetReadDeadline(time.Now().Add(c.deadline))
	// The credential is read before the turn, so a full set of connections is visible while one of them holds the turn.
	uid, err := c.peerUID(conn)
	if c.acquireTurn(ticket) {
		// The time spent waiting for the turn does not count.
		_ = conn.SetReadDeadline(time.Now().Add(c.deadline))
	}
	if err != nil || uid != ctlUID {
		if c.refusing.CompareAndSwap(false, true) {
			if err != nil {
				c.logf("control socket: refused a connection whose credential cannot be read: %v", err)
			} else {
				c.logf("control socket: refused a connection from uid %d: only uid %d may push", uid, ctlUID)
			}
		}
		return
	}
	c.refusing.Store(false)
	in := &ctlInput{conn: conn, oob: make([]byte, syscall.CmsgSpace(4*ctlRightsRoom))}
	defer in.closeRights()      // before the connection is closed: the sender sees its sockets go
	reply := func(msg string) { // its own deadline: the read that failed may have used up the first
		_ = conn.SetWriteDeadline(time.Now().Add(c.deadline))
		_, _ = conn.Write([]byte(strings.ReplaceAll(msg, "\n", " ") + "\n"))
	}
	var head [4]byte
	if _, err := io.ReadFull(in, head[:]); err != nil {
		reply("error: no message: " + reason(err).Error())
		return
	}
	n := binary.BigEndian.Uint32(head[:])
	if n == ctlRestart {
		// The restart can take a minute. The turn is given up first, so a list or a certificate is not stuck behind it.
		release()
		if err := c.oneRestart(); err != nil {
			reply("error: " + err.Error())
			return
		}
		reply("ok")
		return
	}
	if c.verb != nil {
		c.verb()
	}
	switch n {
	case ctlAdd, ctlRemove:
		reply(c.listeners.change(n == ctlAdd, in))
		return
	case ctlList:
		_ = conn.SetWriteDeadline(time.Now().Add(c.deadline))
		_, _ = conn.Write([]byte(c.listeners.list()))
		return
	case ctlAddrTable:
		reply(c.addressTable(in))
		return
	}
	if n == 0 || n > ctlMaxPEM {
		reply(fmt.Sprintf("error: a message of %d bytes is not between 1 and %d", n, ctlMaxPEM))
		return
	}
	pem := make([]byte, n)
	if got, err := io.ReadFull(in, pem); err != nil {
		reply(fmt.Sprintf("error: the message ended after %d of %d bytes: %v", got, n, reason(err)))
		return
	}
	if c.certs == nil {
		reply("error: no TLS transport is served, so there is no certificate to replace")
		return
	}
	if err := c.certs.push(pem); err != nil {
		reply("error: " + err.Error())
		return
	}
	reply("ok")
}

// addressTable is the reply to the address table verb: the body, read in full whatever it holds, is validated whole, so that a
// bad line leaves both tables as they were; only a listener-interface entry that is not valid is skipped, with a log line, and
// the rest applies. A good body replaces both, and is logged only when it differs from them. A query reads one table, so no
// query sees one replaced and the other not.
func (c *ctlServer) addressTable(in io.Reader) string {
	var size [4]byte
	if _, err := io.ReadFull(in, size[:]); err != nil {
		return "error: no message: " + reason(err).Error()
	}
	n := binary.BigEndian.Uint32(size[:])
	if n > ctlMaxTable {
		return fmt.Sprintf("error: an address table of %d bytes is over %d", n, ctlMaxTable)
	}
	body := make([]byte, n)
	if got, err := io.ReadFull(in, body); err != nil {
		return fmt.Sprintf("error: the message ended after %d of %d bytes: %v", got, n, reason(err))
	}
	if c.names == nil && c.interfaces == nil {
		return "error: started without --dns-name"
	}
	// A skip is logged only for a push that is applied.
	var skipped []string
	table, err := parseAddressTable(body, func(format string, args ...any) { skipped = append(skipped, fmt.Sprintf(format, args...)) })
	if err != nil {
		return "error: " + err.Error()
	}
	if c.names == nil && len(table.names) > 0 {
		return "error: started without --dns-name"
	}
	if len(table.doh443) > 0 && c.ddr == nil {
		return "error: started without --ddr"
	}
	for _, line := range skipped {
		c.logf("%s", line)
	}
	changed := false
	if c.names != nil {
		changed = !maps.Equal(*c.names.table.Swap(&table.names), table.names)
	}
	if c.interfaces != nil {
		old := c.interfaces.Swap(&table.interfaces)
		if old == nil {
			changed = len(table.interfaces) > 0 || changed
		} else {
			changed = !maps.Equal(*old, table.interfaces) || changed
		}
	}
	if c.ddr != nil {
		changed = !maps.Equal(c.ddr.setDoH443(table.doh443), table.doh443) || changed
	}
	if changed {
		c.logf("address table: %d name answers, %d DoH 443 addresses, %d listener interfaces", len(table.names), len(table.doh443), len(table.interfaces))
	}
	return "ok"
}

// ctlInput is the connection read with recvmsg, so that a descriptor riding with any byte of the message is found and
// owned here: whatever no verb takes is closed when the handler ends. Descriptors on bytes never read are the kernel's.
type ctlInput struct {
	conn *net.UnixConn
	oob  []byte
	fds  []int // received and neither taken nor closed yet
	cut  bool  // the kernel dropped control data that did not fit oob, or it did not parse
}

func (in *ctlInput) Read(p []byte) (int, error) {
	n, oobn, flags, _, err := in.conn.ReadMsgUnix(p, in.oob)
	in.cut = in.cut || flags&syscall.MSG_CTRUNC != 0
	msgs, perr := syscall.ParseSocketControlMessage(in.oob[:oobn])
	in.cut = in.cut || perr != nil
	for i := range msgs {
		if fds, err := syscall.ParseUnixRights(&msgs[i]); err == nil {
			in.fds = append(in.fds, fds...)
		}
	}
	return max(n, 0), err // recvmsg's n is -1 on a timeout: an io.Reader's is not
}

func (in *ctlInput) closeRights() {
	for _, fd := range in.fds {
		_ = syscall.Close(fd)
	}
	in.fds = nil
}

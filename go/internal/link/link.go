// Package link is the Outpost's only channel to Core (#4303): a SOCK_SEQPACKET socketpair over which the Outpost hands Core
// each API connection it accepted, as one message of the caller's uid (4 bytes, little-endian) and the connection's fd
// (SCM_RIGHTS). Core keeps no listening socket; the uid is the kernel credential the Outpost read when the caller connected.
// Where the Outpost is not Core's parent, Core instead connects for each job request to a SOCK_SEQPACKET socket the Outpost
// listens on (--jobs-socket, #4759), and the messages are the same.
package link

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// socketpair makes a Unix socketpair whose ends are close-on-exec from creation, so no program started meanwhile (Core
// started again) inherits either end.
func socketpair(typ int) ([2]int, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, typ|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fds, fmt.Errorf("socketpair: %w", err)
	}
	return fds, nil
}

// ReadMsg is c.ReadMsgUnix with every descriptor it receives close-on-exec from the moment it arrives (MSG_CMSG_CLOEXEC).
// The standard library marks them only after the receive on FreeBSD, so a program forked in between would inherit them
// (#4445). Like ReadMsgUnix it waits up to c's read deadline and reports a zero-byte read as io.EOF; its errors are not
// wrapped in a *net.OpError.
func ReadMsg(c *net.UnixConn, p, oob []byte) (n, oobn, flags int, err error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, 0, 0, err
	}
	if rerr := raw.Read(func(fd uintptr) bool {
		for {
			n, oobn, flags, _, err = unix.Recvmsg(int(fd), p, oob, unix.MSG_CMSG_CLOEXEC)
			if err != unix.EINTR {
				return err != unix.EAGAIN
			}
		}
	}); rerr != nil {
		return 0, 0, 0, rerr
	}
	if n == 0 && err == nil {
		err = io.EOF
	}
	return n, oobn, flags, err
}

// recvmsg reads one message into p with up to maxFDs descriptors (ReadMsg). Descriptors that came with an error, the
// peer's EOF included, are closed.
func recvmsg(c *net.UnixConn, p []byte, maxFDs int) (n int, fds []int, err error) {
	oob := make([]byte, unix.CmsgSpace(4*maxFDs))
	n, oobn, _, err := ReadMsg(c, p, oob)
	if cmsgs, perr := unix.ParseSocketControlMessage(oob[:max(oobn, 0)]); perr == nil {
		for i := range cmsgs {
			if rights, perr := unix.ParseUnixRights(&cmsgs[i]); perr == nil {
				fds = append(fds, rights...)
			}
		}
	}
	if err != nil {
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
		return 0, nil, err
	}
	return n, fds, nil
}

// Pair makes the link: the Outpost keeps the first end; the second, as a file, goes to Core as an inherited fd.
func Pair() (outpost *net.UnixConn, core *os.File, err error) {
	fds, err := socketpair(syscall.SOCK_SEQPACKET)
	if err != nil {
		return nil, nil, err
	}
	mine := os.NewFile(uintptr(fds[0]), "link")
	defer mine.Close()
	c, err := net.FileConn(mine)
	if err != nil {
		_ = syscall.Close(fds[1])
		return nil, nil, err
	}
	return c.(*net.UnixConn), os.NewFile(uintptr(fds[1]), "link"), nil
}

// Dial makes a stream socketpair, hands one end to Core over the link with uid, and returns the other end. A link that is full,
// as Core runs but takes no connection, holds it up to ctx's end.
func Dial(ctx context.Context, l *net.UnixConn, uid uint32) (net.Conn, error) {
	fds, err := socketpair(syscall.SOCK_STREAM)
	if err != nil {
		return nil, err
	}
	theirs := os.NewFile(uintptr(fds[1]), "api")
	defer theirs.Close() // Core holds its own copy once the message is sent
	mine := os.NewFile(uintptr(fds[0]), "api")
	defer mine.Close()
	var msg [4]byte
	binary.LittleEndian.PutUint32(msg[:], uid)
	if err := sendmsg(ctx, l, msg[:], syscall.UnixRights(int(theirs.Fd()))); err != nil {
		return nil, fmt.Errorf("handing the connection to Core: %w", err)
	}
	return net.FileConn(mine)
}

// sendmsg sends one message, up to ctx's end. It tries again every 10 ms while l is full: l is everyone's, and a write deadline on
// it would be too.
func sendmsg(ctx context.Context, l *net.UnixConn, p, oob []byte) error {
	raw, err := l.SyscallConn()
	if err != nil {
		return err
	}
	for {
		var sent error
		if err := raw.Write(func(fd uintptr) bool {
			sent = unix.Sendmsg(int(fd), p, oob, nil, unix.MSG_DONTWAIT)
			return true
		}); err != nil {
			return err
		}
		if sent != unix.EAGAIN && sent != unix.EINTR {
			return sent
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// Conn is a connection handed over the link, with the uid of the process that made it.
type Conn struct {
	net.Conn
	uid uint32
}

// UID is the caller's kernel credential, as the Outpost read it.
func (c *Conn) UID() uint32 { return c.uid }

// Listener accepts the connections the Outpost hands over.
type Listener struct {
	l      *net.UnixConn
	onEOF  func()
	closed chan struct{}
	once   sync.Once // onEOF
	shut   sync.Once // closed
}

// Listen takes Core's end of the link. onEOF (may be nil) runs once when the Outpost's end goes away; Accept then waits for
// Close, so a server stops only when its owner shuts it down.
func Listen(f *os.File, onEOF func()) (*Listener, error) {
	defer f.Close()
	c, err := net.FileConn(f)
	if err != nil {
		return nil, err
	}
	l, ok := c.(*net.UnixConn)
	if !ok {
		_ = c.Close()
		return nil, fmt.Errorf("%s is not a Unix socket", f.Name())
	}
	return &Listener{l: l, onEOF: onEOF, closed: make(chan struct{})}, nil
}

func (ln *Listener) Accept() (net.Conn, error) {
	for {
		var msg [4]byte
		n, rights, err := recvmsg(ln.l, msg[:], 1)
		select {
		case <-ln.closed:
			return nil, net.ErrClosed
		default:
		}
		if err != nil {
			return nil, ln.eof()
		}
		fd := -1
		for _, r := range rights {
			if fd < 0 {
				fd = r
			} else {
				_ = syscall.Close(r)
			}
		}
		if fd < 0 || n != 4 {
			if fd >= 0 {
				_ = syscall.Close(fd)
			}
			continue // not a handover: nothing to serve
		}
		f := os.NewFile(uintptr(fd), "api")
		c, err := net.FileConn(f)
		_ = f.Close()
		if err != nil {
			continue
		}
		return &Conn{Conn: c, uid: binary.LittleEndian.Uint32(msg[:])}, nil
	}
}

// eof reports the Outpost's end gone, once, then waits for Close.
func (ln *Listener) eof() error {
	ln.once.Do(func() {
		if ln.onEOF != nil {
			ln.onEOF()
		}
	})
	<-ln.closed
	return net.ErrClosed
}

func (ln *Listener) Close() (err error) {
	ln.shut.Do(func() {
		close(ln.closed)
		err = ln.l.Close()
	})
	return err
}

func (ln *Listener) Addr() net.Addr { return ln.l.LocalAddr() }

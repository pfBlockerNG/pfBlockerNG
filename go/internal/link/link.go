// Package link is the Outpost's only channel to Core (#4303): a SOCK_SEQPACKET socketpair over which the Outpost hands Core
// each API connection it accepted, as one message of the caller's uid (4 bytes, little-endian) and the connection's fd
// (SCM_RIGHTS). Core keeps no listening socket; the uid is the kernel credential the Outpost read when the caller connected.
// Standard library only: the Outpost links it.
package link

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"sync"
	"syscall"
)

// socketpair makes a close-on-exec Unix socketpair. ForkLock keeps a program forked meanwhile (Core started again) from
// inheriting either end before it is close-on-exec, as the standard library does where SOCK_CLOEXEC is missing.
func socketpair(typ int) ([2]int, error) {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, typ, 0)
	if err != nil {
		return fds, fmt.Errorf("socketpair: %w", err)
	}
	syscall.CloseOnExec(fds[0])
	syscall.CloseOnExec(fds[1])
	return fds, nil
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

// Dial makes a stream socketpair, hands one end to Core over the link with uid, and returns the other end.
func Dial(l *net.UnixConn, uid uint32) (net.Conn, error) {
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
	if _, _, err := l.WriteMsgUnix(msg[:], syscall.UnixRights(int(theirs.Fd())), nil); err != nil {
		return nil, fmt.Errorf("handing the connection to Core: %w", err)
	}
	return net.FileConn(mine)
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
		oob := make([]byte, syscall.CmsgSpace(4))
		n, oobn, _, _, err := ln.l.ReadMsgUnix(msg[:], oob)
		select {
		case <-ln.closed:
			return nil, net.ErrClosed
		default:
		}
		if err != nil || n == 0 && oobn == 0 {
			return nil, ln.eof()
		}
		fd := -1
		if cmsgs, err := syscall.ParseSocketControlMessage(oob[:oobn]); err == nil {
			for _, m := range cmsgs {
				if rights, err := syscall.ParseUnixRights(&m); err == nil {
					for _, r := range rights {
						if fd < 0 {
							fd = r
						} else {
							_ = syscall.Close(r)
						}
					}
				}
			}
		}
		if fd < 0 || n != 4 {
			if fd >= 0 {
				_ = syscall.Close(fd)
			}
			continue // not a handover: nothing to serve
		}
		syscall.CloseOnExec(fd)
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

//go:build linux

package main

import (
	"encoding/binary"
	"fmt"
	"iter"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// What the Outpost's netlink messages share: the firewall events it reads (nflog.go), the connections it ends (conntrack.go) and the
// default routes it looks for (killlisted.go).

const (
	receiveQueue = 8 << 20 // a socket's buffer, room for a burst of tens of thousands of packets or table entries

	sizeofNfgenmsg = 4
	sizeofNlattr   = 4
	nlaTypeMask    = 0x3fff // linux/netlink.h
)

// source gives out what a netlink socket receives.
type source interface {
	// Read reads one datagram of messages; kernel: the kernel sent it.
	Read(b []byte) (n int, kernel bool, err error)
	Close() error // ends a Read too
}

// netfilterSocket is a netlink socket to the kernel's netfilter, or its routes. What is written to it goes to the kernel.
type netfilterSocket struct {
	*os.File
	raw syscall.RawConn
}

func openNetfilter() (netfilterSocket, error) { return openNetlink(unix.NETLINK_NETFILTER) }

func openNetlink(protocol int) (netfilterSocket, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, protocol)
	if err != nil {
		return netfilterSocket{}, fmt.Errorf("a netlink socket: %w", err)
	}
	f := os.NewFile(uintptr(fd), "netlink")
	if unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, receiveQueue) != nil {
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, receiveQueue) // a container's root may not pass rmem_max
	}
	raw, err := f.SyscallConn()
	if err != nil {
		_ = f.Close()
		return netfilterSocket{}, err
	}
	return netfilterSocket{f, raw}, nil
}

func (s netfilterSocket) Read(b []byte) (n int, kernel bool, err error) {
	waited := s.raw.Read(func(fd uintptr) bool {
		var from unix.Sockaddr
		n, from, err = unix.Recvfrom(int(fd), b, 0)
		sender, ok := from.(*unix.SockaddrNetlink)
		kernel = ok && sender.Pid == 0
		return err != unix.EAGAIN
	})
	if waited != nil {
		return 0, false, waited
	}
	return n, kernel, err
}

// netlinkMessage is a message's header and what follows it.
type netlinkMessage struct {
	kind, flags uint16
	seq         uint32
	body        []byte
}

// nextMessage cuts the first message off b. ok: the message is whole.
func nextMessage(b []byte) (m netlinkMessage, rest []byte, ok bool) {
	if len(b) < unix.SizeofNlMsghdr {
		return m, nil, false
	}
	size := int(int32(binary.NativeEndian.Uint32(b)))
	if size < unix.SizeofNlMsghdr || size > len(b) {
		return m, nil, false
	}
	m = netlinkMessage{binary.NativeEndian.Uint16(b[4:]), binary.NativeEndian.Uint16(b[6:]), binary.NativeEndian.Uint32(b[8:]), b[unix.SizeofNlMsghdr:size]}
	return m, b[min(len(b), aligned(size)):], true
}

// errno is the error number that the body of an answer (NLMSG_ERROR, NLMSG_DONE) starts with, 0 for a success. ok: it has one.
func (m netlinkMessage) errno() (e unix.Errno, ok bool) {
	if len(m.body) < 4 {
		return 0, false
	}
	return unix.Errno(-int32(binary.NativeEndian.Uint32(m.body))), true
}

// attributes gives out the kind and value of each attribute in b, as far as they are whole.
func attributes(b []byte) iter.Seq2[uint16, []byte] {
	return func(yield func(uint16, []byte) bool) {
		for len(b) >= sizeofNlattr {
			size := int(binary.NativeEndian.Uint16(b))
			if size < sizeofNlattr || size > len(b) || !yield(binary.NativeEndian.Uint16(b[2:])&nlaTypeMask, b[sizeofNlattr:size]) {
				return
			}
			b = b[min(len(b), aligned(size)):]
		}
	}
}

// aligned is n rounded up to netlink's alignment.
func aligned(n int) int { return (n + unix.NLMSG_ALIGNTO - 1) &^ (unix.NLMSG_ALIGNTO - 1) }

// netfilterRequest starts a request to the kernel; appendAttribute adds to it.
func netfilterRequest(kind, flags uint16, family uint8, resource uint16) []byte {
	b := make([]byte, unix.SizeofNlMsghdr, 128)
	binary.NativeEndian.PutUint16(b[4:], kind)
	binary.NativeEndian.PutUint16(b[6:], unix.NLM_F_REQUEST|flags)
	b = binary.BigEndian.AppendUint16(append(b, family, unix.NFNETLINK_V0), resource)
	binary.NativeEndian.PutUint32(b, uint32(len(b)))
	return b
}

// appendAttribute adds an attribute to the request b.
func appendAttribute(b []byte, kind uint16, value ...byte) []byte {
	b = binary.NativeEndian.AppendUint16(b, uint16(sizeofNlattr+len(value)))
	b = append(binary.NativeEndian.AppendUint16(b, kind), value...)
	b = append(b, make([]byte, aligned(len(b))-len(b))...)
	binary.NativeEndian.PutUint32(b, uint32(len(b)))
	return b
}

//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/eventsend"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
)

const (
	eventsEvery  = time.Second      // how often waiting events are sent, and a group that cannot be read is tried again
	copied       = 256              // the bytes of a packet the kernel copies: its headers, IPv6 extension headers included
	receiveQueue = 8 << 20          // the socket's buffer, room for a burst of tens of thousands of packets
	nameKept     = 10 * time.Second // how long an interface's name stands before it is looked up again
	maxRefused   = 100              // the prefixes without events that are logged
)

// source gives out the messages of one NFLOG group.
type source interface {
	// Read reads one datagram of messages; kernel: the kernel sent it.
	Read(b []byte) (n int, kernel bool, err error)
	Close() error // ends a Read too
}

// nflog sends the packets that pfBlockerNG's rules log to an NFLOG group to Core as firewall events (#4854). One goroutine reads
// the group into the queue and another empties it, so reading never waits for Core.
type nflog struct {
	group       uint16
	open        func(group uint16) (source, error)
	ifName      func(index int) (string, error)
	now         func() time.Time
	tick, retry <-chan time.Time // when to send what waits, and when to try again a group that cannot be read
	logf        func(string, ...any)

	queue            *eventsend.Queue
	full             chan struct{} // a whole call waits: send it before the next tick
	reading, sending eventsend.Failure
	names            map[uint32]nameAt
	refused          map[string]bool // the prefixes logged because they made no event
}

// nameAt is an interface's name and when it was looked up.
type nameAt struct {
	name string
	at   time.Time
}

func newNflog(group uint16, send func(context.Context, []byte) (int, error), logf func(string, ...any)) *nflog {
	what := fmt.Sprintf("the firewall events of NFLOG group %d", group)
	return &nflog{group: group, open: openGroup, ifName: interfaceName, now: time.Now, logf: logf,
		queue: eventsend.New(send, logf), full: make(chan struct{}, 1), names: map[uint32]nameAt{}, refused: map[string]bool{},
		reading: eventsend.Failure{What: "cannot read " + what, Logf: logf}, sending: eventsend.Failure{What: "cannot send " + what, Logf: logf}}
}

// sendEvents calls FirewallEvents on Core's API.
func (c *coreAPI) sendEvents(ctx context.Context, body []byte) (status int, err error) {
	err = c.call(ctx, "FirewallEvents", json.RawMessage(body), func(resp *http.Response) error {
		status = resp.StatusCode
		return nil
	})
	return status, err
}

// start runs l on the real clock until the function it returns is called, which waits for its end.
func (l *nflog) start() (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	tick, retry := time.NewTicker(eventsEvery), time.NewTicker(eventsEvery)
	l.tick, l.retry = tick.C, retry.C
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer tick.Stop()
		defer retry.Stop()
		l.run(ctx)
	}()
	return func() { cancel(); <-done }
}

// run reads the group and sends its events until ctx ends.
func (l *nflog) run(ctx context.Context) {
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		l.send(ctx)
	}()
	for {
		err := l.read(ctx)
		if ctx.Err() != nil {
			break
		}
		l.reading.Outcome(err)
		select {
		case <-ctx.Done():
		case <-l.retry:
		}
	}
	<-sent
}

// send sends what waits at each tick, and at once while whole calls wait. After a call that has to wait only a tick repeats it.
func (l *nflog) send(ctx context.Context) {
	full := l.full
	for {
		select {
		case <-ctx.Done():
			return
		case <-l.tick:
		case <-full:
		}
		err := l.queue.Flush(ctx)
		if ctx.Err() != nil {
			return
		}
		l.sending.Outcome(err)
		if full = l.full; err != nil {
			full = nil
		}
	}
}

// read binds the group and reads it until that fails or ctx ends.
func (l *nflog) read(ctx context.Context) error {
	src, err := l.open(l.group)
	if err != nil {
		return err
	}
	defer src.Close()
	defer context.AfterFunc(ctx, func() { _ = src.Close() })()
	next := uint32(0) // the sequence number that comes next: a new bind starts again at 0
	for b := make([]byte, 64<<10); ; {
		n, kernel, err := src.Read(b)
		switch {
		case errors.Is(err, unix.ENOBUFS): // the buffer ran over: the next number says how many packets were lost
		case errors.Is(err, unix.EINTR):
		case err != nil:
			return err
		case kernel:
			if err := l.messages(b[:n], &next); err != nil {
				return err
			}
		}
	}
}

// messages takes a datagram's messages: packets, and the kernel's answer to the bind, which is the error when it refused.
func (l *nflog) messages(b []byte, next *uint32) error {
	for len(b) >= unix.SizeofNlMsghdr {
		size := int(int32(binary.NativeEndian.Uint32(b)))
		if size < unix.SizeofNlMsghdr || size > len(b) {
			return nil
		}
		body := b[unix.SizeofNlMsghdr:size]
		switch kind := binary.NativeEndian.Uint16(b[4:]); {
		case kind == unix.NLMSG_ERROR && len(body) >= 4:
			switch errno := unix.Errno(-int32(binary.NativeEndian.Uint32(body))); errno {
			case 0:
				l.reading.Outcome(nil)
			case unix.EPERM: // the kernel has the one answer for both
				return errors.New("another reader holds the group, or the Outpost lacks CAP_NET_ADMIN")
			default:
				return errno
			}
		case kind == unix.NFNL_SUBSYS_ULOG<<8|nfulnlMsgPacket && len(body) >= sizeofNfgenmsg:
			p := readLogged(body[sizeofNfgenmsg:])
			if p.numbered {
				if gap := p.seq - *next; gap < 1<<31 { // numbers wrap; one that went back tells of no loss
					l.queue.Lose(int(gap))
				}
				*next = p.seq + 1
			}
			l.packet(p)
		}
		b = b[min(len(b), aligned(size)):]
	}
	return nil
}

// packet queues the event of one logged packet, or logs why there is none.
func (l *nflog) packet(p logged) {
	e, err := ruleEvent(p.prefix)
	if err == nil {
		now := l.now()
		if e.Time = p.when; e.Time.IsZero() {
			e.Time = now
		}
		readPacket(&e, p.packet)
		index := p.in
		if e.Direction = firewall.In; index == 0 { // the box's own packet
			index, e.Direction = p.out, firewall.Out
		}
		if index != 0 {
			e.Interface = l.nameOf(index, now)
		}
		err = e.Check()
	}
	if err != nil {
		l.refuse(p.prefix, err)
		return
	}
	if l.queue.Add(e) >= eventsend.Batch {
		select {
		case l.full <- struct{}{}:
		default:
		}
	}
}

// nameOf is an interface's name. One that is gone keeps the name it had, or is named by its index.
func (l *nflog) nameOf(index uint32, now time.Time) string {
	n, known := l.names[index]
	if known && now.Sub(n.at) < nameKept {
		return n.name
	}
	if name, err := l.ifName(int(index)); err == nil {
		n.name = name
	} else if !known {
		n.name = fmt.Sprintf("if%d", index)
	}
	n.at = now
	l.names[index] = n
	return n.name
}

// refuse logs a prefix whose packets make no event, once each.
func (l *nflog) refuse(prefix string, err error) {
	if l.refused[prefix] || len(l.refused) > maxRefused {
		return
	}
	l.refused[prefix] = true
	if len(l.refused) > maxRefused {
		l.logf("more than %d NFLOG prefixes made no firewall event: the others are not logged", maxRefused)
		return
	}
	l.logf("a packet logged with the NFLOG prefix %q makes no firewall event, which is logged once: %v", prefix, err)
}

func interfaceName(index int) (string, error) {
	i, err := net.InterfaceByIndex(index)
	if err != nil {
		return "", err
	}
	return i.Name, nil
}

// groupSocket is the netlink socket an NFLOG group is bound to.
type groupSocket struct {
	*os.File
	raw syscall.RawConn
}

// openGroup asks the kernel for the packets of group. The kernel's answer comes with the packets (messages).
func openGroup(group uint16) (source, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_NETFILTER)
	if err != nil {
		return nil, fmt.Errorf("a netlink socket: %w", err)
	}
	f := os.NewFile(uintptr(fd), "nflog")
	if unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, receiveQueue) != nil {
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, receiveQueue) // a container's root may not pass rmem_max
	}
	raw, err := f.SyscallConn()
	if err == nil {
		err = unix.Sendto(fd, bindMessage(group), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return groupSocket{f, raw}, nil
}

func (s groupSocket) Read(b []byte) (n int, kernel bool, err error) {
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

// bindMessage binds group to the socket that sends it, with packets copied up to copied bytes and numbered.
func bindMessage(group uint16) []byte {
	attribute := func(b []byte, kind uint16, value ...byte) []byte {
		b = binary.NativeEndian.AppendUint16(b, uint16(sizeofNlattr+len(value)))
		b = append(binary.NativeEndian.AppendUint16(b, kind), value...)
		return append(b, make([]byte, aligned(len(b))-len(b))...)
	}
	b := make([]byte, unix.SizeofNlMsghdr, 64)
	b = binary.BigEndian.AppendUint16(append(b, unix.AF_UNSPEC, unix.NFNETLINK_V0), group)
	b = attribute(b, nfulaCfgCmd, nfulnlCfgCmdBind)
	b = attribute(b, nfulaCfgMode, append(binary.BigEndian.AppendUint32(nil, copied), nfulnlCopyPacket, 0)...)
	b = attribute(b, nfulaCfgFlags, 0, nfulnlCfgFSeq)
	binary.NativeEndian.PutUint32(b, uint32(len(b)))
	binary.NativeEndian.PutUint16(b[4:], unix.NFNL_SUBSYS_ULOG<<8|nfulnlMsgConfig)
	binary.NativeEndian.PutUint16(b[6:], unix.NLM_F_REQUEST|unix.NLM_F_ACK)
	return b
}

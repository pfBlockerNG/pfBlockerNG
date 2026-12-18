//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"

	"golang.org/x/sys/unix"
)

// The kernel's numbers of linux/netfilter/nfnetlink_conntrack.h, which golang.org/x/sys lacks.
const (
	ctMsgNew    = 0 // IPCTNL_MSG_CT_NEW, also the kind of a dump's entries
	ctMsgGet    = 1
	ctMsgDelete = 2

	ctaTupleOrig  = 1
	ctaTupleReply = 2
	ctaID         = 12
	ctaZone       = 18

	ctaTupleIP = 1

	ctaIPv4Src = 1
	ctaIPv4Dst = 2
	ctaIPv6Src = 3
	ctaIPv6Dst = 4
)

// dumpTries bounds how often an incomplete dump is read.
const dumpTries = 3

// errIncomplete says that entries may be missing from what the kernel sent.
var errIncomplete = errors.New("the kernel's answer is incomplete")

// netfilter is a netlink socket that requests are written to.
type netfilter interface {
	source
	io.Writer
}

// connection is what the kernel says of one entry of its connection tracking table.
type connection struct {
	family    uint8
	addresses [4]netip.Addr // source and destination, of the original and of the reply direction; not valid: not shown
	tuple     []byte        // the original direction's
	zone, id  []byte        // nil: not shown, which for the zone is the default one
}

// readConnection reads the body of an entry's message, as far as its attributes are whole.
func readConnection(b []byte) (c connection) {
	if len(b) < sizeofNfgenmsg {
		return c
	}
	c.family = b[0]
	var reply []byte
	for kind, value := range attributes(b[sizeofNfgenmsg:]) {
		switch kind {
		case ctaTupleOrig:
			c.tuple = value
		case ctaTupleReply:
			reply = value
		case ctaZone:
			c.zone = value
		case ctaID:
			c.id = value
		}
	}
	readAddresses(c.tuple, c.addresses[:2]) // of the very tuple that the deletion names
	readAddresses(reply, c.addresses[2:])
	return c
}

// readAddresses reads a tuple's source and destination into to.
func readAddresses(tuple []byte, to []netip.Addr) {
	for kind, value := range attributes(tuple) {
		if kind != ctaTupleIP {
			continue
		}
		for kind, value := range attributes(value) {
			a, _ := netip.AddrFromSlice(value)
			switch kind {
			case ctaIPv4Src, ctaIPv6Src:
				to[0] = a.Unmap()
			case ctaIPv4Dst, ctaIPv6Dst:
				to[1] = a.Unmap()
			}
		}
	}
}

// whole reports whether c shows all that matching and deleting it needs.
func (c connection) whole() bool {
	return len(c.id) == 4 && !slices.Contains(c.addresses[:], netip.Addr{})
}

// deletion is the request that deletes c, which is whole: without a tuple the kernel would empty the table, and without the id it
// would delete a newer connection with the same tuple.
func (c connection) deletion() []byte {
	b := netfilterRequest(unix.NFNL_SUBSYS_CTNETLINK<<8|ctMsgDelete, unix.NLM_F_ACK, c.family, 0)
	b = appendAttribute(b, ctaTupleOrig|unix.NLA_F_NESTED, c.tuple...)
	if c.zone != nil {
		b = appendAttribute(b, ctaZone, c.zone...)
	}
	return appendAttribute(b, ctaID, c.id...)
}

// conntrack asks the kernel about its connection tracking table, one request at a time.
type conntrack struct {
	netfilter
	seq uint32
	buf []byte
}

// withConntrack runs run on a socket of its own, which the end of ctx closes.
func withConntrack(ctx context.Context, open func() (netfilter, error), run func(*conntrack) error) error {
	socket, err := open()
	if err != nil {
		return err
	}
	defer socket.Close()
	defer context.AfterFunc(ctx, func() { _ = socket.Close() })()
	err = run(&conntrack{netfilter: socket, buf: make([]byte, 64<<10)}) // the kernel sends a dump in datagrams of up to 32 KiB
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// ask sends request and reads its answer to the end, giving the body of each entry in it to entry.
func (c *conntrack) ask(request []byte, entry func(body []byte) error) error {
	c.seq++
	binary.NativeEndian.PutUint32(request[8:], c.seq)
	if _, err := c.Write(request); err != nil {
		return err
	}
	for {
		n, kernel, err := c.Read(c.buf)
		switch {
		case err == unix.ENOBUFS:
			return errIncomplete
		case err != nil:
			return err
		case !kernel:
			continue
		}
		for b := c.buf[:n]; len(b) > 0; {
			m, rest, ok := nextMessage(b)
			if !ok {
				return errIncomplete
			}
			b = rest
			if m.seq != c.seq {
				continue
			}
			if m.flags&unix.NLM_F_DUMP_INTR != 0 {
				return errIncomplete
			}
			switch m.kind {
			case unix.NLMSG_DONE, unix.NLMSG_ERROR:
				switch errno, ok := m.errno(); {
				case !ok:
					return errIncomplete
				case errno != 0:
					return errno
				}
				return nil
			case unix.NFNL_SUBSYS_CTNETLINK<<8 | ctMsgNew:
				if err := entry(m.body); err != nil {
					return err
				}
			}
		}
	}
}

// dumpConnections reads the table once and returns what pick keeps of each entry. The rest is not held: the table can hold hundreds
// of thousands.
func dumpConnections[T any](ctx context.Context, open func() (netfilter, error), pick func(connection) (T, bool)) (kept []T, err error) {
	err = withConntrack(ctx, open, func(c *conntrack) error {
		return c.ask(netfilterRequest(unix.NFNL_SUBSYS_CTNETLINK<<8|ctMsgGet, unix.NLM_F_DUMP, unix.AF_UNSPEC, 0), func(body []byte) error {
			found := readConnection(body)
			if !found.whole() {
				return errIncomplete
			}
			if k, ok := pick(found); ok {
				kept = append(kept, k)
			}
			return nil
		})
	})
	return kept, err
}

// readConnections is dumpConnections, read again when the dump is incomplete.
func readConnections[T any](ctx context.Context, open func() (netfilter, error), pick func(connection) (T, bool)) ([]T, error) {
	kept, err := dumpConnections(ctx, open, pick)
	for try := 1; err == errIncomplete && try < dumpTries; try++ {
		kept, err = dumpConnections(ctx, open, pick)
	}
	if err != nil {
		return nil, fmt.Errorf("cannot read the connection tracking table: %w", err)
	}
	return kept, nil
}

// ofListed picks the deletion of each entry that has a listed address.
func ofListed(listed map[netip.Addr]bool) func(connection) ([]byte, bool) {
	return func(c connection) ([]byte, bool) {
		if !slices.ContainsFunc(c.addresses[:], func(a netip.Addr) bool { return listed[a] }) {
			return nil, false
		}
		return c.deletion(), true
	}
}

// endConnections deletes the entries that have a listed address.
func endConnections(ctx context.Context, open func() (netfilter, error), listed map[netip.Addr]bool) error {
	deletions, err := readConnections(ctx, open, ofListed(listed))
	if err != nil {
		return err
	}
	_, err = deleteConnections(ctx, open, deletions)
	return err
}

// deleteConnections sends deletions and returns how many entries they ended. One that is gone is no error, and one that the kernel
// does not delete does not stop the others.
func deleteConnections(ctx context.Context, open func() (netfilter, error), deletions [][]byte) (ended int, err error) {
	if len(deletions) == 0 {
		return 0, nil
	}
	err = withConntrack(ctx, open, func(c *conntrack) error {
		failed, first := 0, error(nil)
		for _, d := range deletions {
			if ctx.Err() != nil {
				break
			}
			switch err := c.ask(d, func([]byte) error { return nil }); {
			case err == nil:
				ended++
			case err != unix.ENOENT:
				if failed++; first == nil {
					first = err
				}
			}
		}
		if failed == 0 {
			return nil
		}
		return fmt.Errorf("the kernel did not end %d of %d connections, the first because: %w", failed, len(deletions), first)
	})
	return ended, err
}

//go:build linux

package main

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

const (
	// perMessage is the ranges turned into the library's elements at a time, each of which takes several times the memory of a
	// range. The library makes one message of them: their at most 64 bytes a range stay under its limit, 64,511 bytes.
	perMessage = 1000
	rangeSize  = 72 // the bytes a range takes of the batch at most, its share of the message around it included
)

// nftFamilies are nftables' table families by the names nft gives them.
var nftFamilies = map[string]nftables.TableFamily{"inet": nftables.TableFamilyINet, "ip": nftables.TableFamilyIPv4, "ip6": nftables.TableFamilyIPv6,
	"arp": nftables.TableFamilyARP, "bridge": nftables.TableFamilyBridge, "netdev": nftables.TableFamilyNetdev}

// replaceOverNetlink replaces the members of a set of table whole with those of body, in one transaction: all of it, or an error
// and nothing. The error is an unix.ENOENT when the kernel holds no such set. It names that set alone, so the members of the
// other sets of the table are not read (#5115). ctx is checked last before the library builds and sends the batch; the kernel
// carries out the transaction within the send.
func replaceOverNetlink(table string, opts ...nftables.ConnOption) func(ctx context.Context, set string, body []byte) error {
	family, name, _ := strings.Cut(table, " ")
	return func(ctx context.Context, set string, body []byte) error {
		all, err := ranges(body)
		if err != nil {
			return err
		}
		size := len(all)*rangeSize + 4096 // of the batch, at most; not taken in the socket's option, which would keep the ranges in memory
		// The library opens the socket in Flush and closes it there.
		c, err := nftables.New(append(opts, nftables.WithSockOptions(func(sock *netlink.Conn) error {
			// The kernel answers each message that fails, and with the whole message unless told not to: a long list for a missing
			// set would overrun the socket, which hides the answers.
			_ = sock.SetOption(netlink.CapAcknowledge, true)
			_ = sock.SetReadBuffer(receiveQueue)
			_ = sock.SetWriteBuffer(size) // the batch is one datagram; too small a buffer fails the send
			return selectable(sock)
		}))...)
		if err != nil {
			return err
		}
		to := &nftables.Set{Table: &nftables.Table{Family: nftFamilies[family], Name: name}, Name: set}
		c.FlushSet(to)
		elements := make([]nftables.SetElement, 0, 2*perMessage)
		for part := range slices.Chunk(all, perMessage) {
			elements = elements[:0]
			for _, r := range part {
				end := r.last.Next() // a range ends at the address after it; one up to the family's last address has no end, and is marked so for nft monitor
				elements = append(elements, nftables.SetElement{Key: r.first.AsSlice(), IntervalOpen: !end.IsValid()})
				if end.IsValid() {
					elements = append(elements, nftables.SetElement{Key: end.AsSlice(), IntervalEnd: true})
				}
			}
			if err := c.SetAddElements(to, elements); err != nil {
				return err
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		return c.Flush()
	}
}

// selectable refuses, and closes, a socket whose descriptor select cannot take: the library waits for the kernel's answer with it
// after the send, and such a descriptor ends the process there.
func selectable(sock *netlink.Conn) error {
	raw, err := sock.SyscallConn()
	if err != nil { // a test's socket, which has none
		return nil
	}
	var fd uintptr
	_ = raw.Control(func(n uintptr) { fd = n })
	if fd < unix.FD_SETSIZE {
		return nil
	}
	_ = sock.Close()
	return fmt.Errorf("too many open files: the netlink socket is number %d, and the most is %d", fd, unix.FD_SETSIZE-1)
}

// addrRange is the addresses from first to last, both included.
type addrRange struct{ first, last netip.Addr }

// ranges is the addresses of body's members as the fewest ranges, by address: what the platform's own load of the file makes of
// them in an auto-merge set. The kernel refuses overlapping ranges, and the nft program, changing a set whose ranges lie next to
// each other, loses some of them.
func ranges(body []byte) ([]addrRange, error) {
	all := make([]addrRange, 0, bytes.Count(body, []byte("\n")))
	for line := range bytes.Lines(body) {
		m := string(bytes.TrimSuffix(line, []byte("\n")))
		p, ok := prefix(m)
		if !ok {
			return nil, fmt.Errorf("%s is no address or prefix", quote(m))
		}
		all = append(all, addrRange{p.Addr(), lastOf(p)})
	}
	slices.SortFunc(all, func(a, b addrRange) int { return a.first.Compare(b.first) })
	merged := all[:0]
	for _, r := range all {
		if n := len(merged) - 1; n >= 0 && (r.first.Compare(merged[n].last) <= 0 || r.first == merged[n].last.Next()) {
			if r.last.Compare(merged[n].last) > 0 {
				merged[n].last = r.last
			}
			continue
		}
		merged = append(merged, r)
	}
	return merged, nil
}

// lastOf is the last address of p.
func lastOf(p netip.Prefix) netip.Addr {
	if p.IsSingleIP() {
		return p.Addr()
	}
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

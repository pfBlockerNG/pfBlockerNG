//go:build linux

package main

import (
	"bytes"
	"context"
	"net/netip"
	"slices"
	"strings"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
)

const (
	// perMessage is the entries of one message: their elements, at most 64 bytes an entry, stay under the 64 KiB of one netlink
	// attribute, so that the library does not cut an entry's start from its end.
	perMessage = 1000
	entrySize  = 72 // the bytes an entry takes of the batch at most, its share of the message around it included
)

// nftFamilies are nftables' table families by the names nft gives them.
var nftFamilies = map[string]nftables.TableFamily{"inet": nftables.TableFamilyINet, "ip": nftables.TableFamilyIPv4, "ip6": nftables.TableFamilyIPv6,
	"arp": nftables.TableFamilyARP, "bridge": nftables.TableFamilyBridge, "netdev": nftables.TableFamilyNetdev}

// replaceOverNetlink replaces the members of a set of table whole with those of body, in one transaction: all of it, or an error
// and nothing. The error is an unix.ENOENT when the kernel holds no such set. It names that set alone, so the other sets of the
// table cost nothing (#5115). A ctx that ends stops it up to the send: the kernel carries out the transaction within that call.
func replaceOverNetlink(table string, opts ...nftables.ConnOption) func(ctx context.Context, set string, body []byte) error {
	family, name, _ := strings.Cut(table, " ")
	return func(ctx context.Context, set string, body []byte) error {
		entries, err := uncovered(body)
		if err != nil {
			return err
		}
		size := len(entries)*entrySize + 4096 // of the batch, at most; not taken in the socket's option, which would keep the entries in memory
		// The library opens the socket in Flush and closes it there.
		c, err := nftables.New(append(opts, nftables.WithSockOptions(func(sock *netlink.Conn) error {
			// The kernel answers each message that fails, and with the whole message unless told not to: a long list for a missing
			// set would overrun the socket, which hides the answers.
			_ = sock.SetOption(netlink.CapAcknowledge, true)
			_ = sock.SetReadBuffer(receiveQueue)
			_ = sock.SetWriteBuffer(size) // the batch is one datagram; too small a buffer fails the send
			return nil
		}))...)
		if err != nil {
			return err
		}
		to := &nftables.Set{Table: &nftables.Table{Family: nftFamilies[family], Name: name}, Name: set}
		c.FlushSet(to)
		elements := make([]nftables.SetElement, 0, 2*perMessage)
		for part := range slices.Chunk(entries, perMessage) {
			if err := ctx.Err(); err != nil {
				return err
			}
			elements = elements[:0]
			for _, p := range part {
				end := after(p)
				elements = append(elements, nftables.SetElement{Key: p.Addr().AsSlice(), IntervalOpen: end == nil})
				if end != nil {
					elements = append(elements, nftables.SetElement{Key: end, IntervalEnd: true})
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

// uncovered is the members of body in the order of their addresses, without each one that another member covers: the kernel
// refuses overlapping entries. Members next to each other stay separate.
func uncovered(body []byte) ([]netip.Prefix, error) {
	all := make([]netip.Prefix, 0, bytes.Count(body, []byte("\n")))
	for line := range bytes.Lines(body) {
		m := string(bytes.TrimSuffix(line, []byte("\n")))
		a, err := netip.ParseAddr(m)
		p := netip.PrefixFrom(a, a.BitLen())
		if err != nil {
			p, err = netip.ParsePrefix(m)
		}
		if err != nil {
			return nil, err
		}
		all = append(all, p)
	}
	slices.SortFunc(all, netip.Prefix.Compare) // a network before all it covers
	kept := all[:0]
	for _, p := range all {
		if len(kept) == 0 || !kept[len(kept)-1].Overlaps(p) {
			kept = append(kept, p)
		}
	}
	return kept, nil
}

// after is the address after p's last one, nil when p holds the last address of its family.
func after(p netip.Prefix) []byte {
	a := p.Addr().AsSlice()
	for i := p.Bits() - 1; i >= 0; i-- { // add one to the network's bits
		bit := byte(0x80 >> (i % 8))
		if a[i/8] ^= bit; a[i/8]&bit != 0 {
			return a
		}
	}
	return nil
}

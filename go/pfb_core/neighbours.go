package main

import (
	"cmp"
	"context"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/clientpolicy"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/pinhole"
)

const (
	neighboursFor  = 5 * time.Second        // how long an answer about an address holds, and a failed read is not tried again
	neighboursKept = 24 * time.Hour         // how long an address without an entry stays its last device's
	neighboursMost = 16384                  // with more addresses than this, those without an entry are forgotten
	neighboursWait = 250 * time.Millisecond // how long the table may hold a query back
)

// neighbours is which MAC address holds each client address (#1621), and on which interface, from the platform's neighbour table. It is
// read when a query or a denied connection (#5744) needs it, and on a clock while a policy says something of Zero Trust and some User has a MAC address (fresh): a new address is known at its first query, as the client asked for the
// platform's own MAC address before it. A client that was silent for a while may ask without that, and the kernel has
// dropped its entry meanwhile: the address stays its.
type neighbours struct {
	read    func(context.Context) (map[netip.Addr]link.Neighbour, error)
	logf    func(string, ...any)
	changed func()        // told when an address has another device, is new or is forgotten; nil: nobody
	reading chan struct{} // holds a token while a read runs: one at a time

	mu     sync.Mutex
	at     time.Time // when the last read began
	failed bool      // it failed: table is as before
	table  map[netip.Addr]holder
	absent map[netip.Addr]time.Time // the addresses asked for that the table read then did not hold
}

// holder is the device that held an address, and the read that saw it last.
type holder struct {
	link.Neighbour
	at time.Time
}

func newNeighbours(read func(context.Context) (map[netip.Addr]link.Neighbour, error), logf func(string, ...any)) *neighbours {
	return &neighbours{read: read, logf: logf, reading: make(chan struct{}, 1), table: map[netip.Addr]holder{}, absent: map[netip.Addr]time.Time{}}
}

// copied is n for a trace (#4299): a look for an address that is not there yet must not tell the device's own first query so.
func (n *neighbours) copied() *neighbours {
	n.mu.Lock()
	defer n.mu.Unlock()
	c := newNeighbours(n.read, func(string, ...any) {})
	c.at, c.failed, c.table, c.absent = n.at, n.failed, maps.Clone(n.table), maps.Clone(n.absent)
	return c
}

// mac is the MAC address that holds addr, "" for none. A platform that does not answer holds the query back neighboursWait at most.
func (n *neighbours) mac(ctx context.Context, addr netip.Addr) string {
	addr = addr.Unmap().WithZone("")
	came := time.Now()
	mac, known := n.known(addr, came)
	if known {
		return mac
	}
	wait, cancel := context.WithTimeout(ctx, neighboursWait)
	defer cancel()
	select {
	case n.reading <- struct{}{}:
		defer func() { <-n.reading }()
	case <-wait.Done():
		return mac
	}
	if mac, known = n.known(addr, came); known { // the read waited for answers this query too
		return mac
	}
	began := time.Now()
	table, err := n.read(wait)
	if err != nil && ctx.Err() != nil { // the query was given up: that says nothing of the table
		return mac
	}
	n.took(began, table, err)
	mac, _ = n.known(addr, came)
	return mac
}

// look is the device that holds addr (#5744), read from the platform if it must. What it returns waits for nothing: see device.
func (n *neighbours) look(ctx context.Context, addr netip.Addr) func() pinhole.Device {
	n.mac(ctx, addr)
	return func() pinhole.Device { return n.device(addr) }
}

// device is the device that holds addr by what is known now: its MAC address and all its addresses, addr first and then those seen last.
func (n *neighbours) device(addr netip.Addr) pinhole.Device {
	addr = addr.Unmap().WithZone("")
	n.mu.Lock()
	defer n.mu.Unlock()
	is := n.table[addr].Neighbour
	d := pinhole.Device{MAC: is.MAC, Interface: is.Interface, Addresses: []netip.Addr{addr}}
	if d.MAC == "" {
		return d
	}
	for a, h := range n.table {
		if h.Neighbour == is && a != addr {
			d.Addresses = append(d.Addresses, a)
		}
	}
	slices.SortFunc(d.Addresses[1:], func(a, b netip.Addr) int {
		return cmp.Or(n.table[b].at.Compare(n.table[a].at), a.Compare(b))
	})
	return d
}

// fresh reads the table unless the last read is recent.
func (n *neighbours) fresh(ctx context.Context) {
	wait, cancel := context.WithTimeout(ctx, neighboursWait)
	defer cancel()
	select {
	case n.reading <- struct{}{}:
		defer func() { <-n.reading }()
	case <-wait.Done():
		return
	}
	began := time.Now()
	n.mu.Lock()
	recent := began.Sub(n.at) < neighboursFor
	n.mu.Unlock()
	if recent {
		return
	}
	if table, err := n.read(wait); err == nil || ctx.Err() == nil {
		n.took(began, table, err)
	}
}

// macs is the MAC address of each address known now.
func (n *neighbours) macs() map[netip.Addr]string {
	n.mu.Lock()
	defer n.mu.Unlock()
	all := make(map[netip.Addr]string, len(n.table))
	for a, h := range n.table {
		all[a] = h.MAC
	}
	return all
}

// macFor is mac, and "" when no User of g has a MAC address: then no table is read.
func (n *neighbours) macFor(ctx context.Context, g *clientpolicy.Generation, addr netip.Addr) string {
	if !g.NeedsMAC() {
		return ""
	}
	return n.mac(ctx, addr)
}

// took records a read that began then.
func (n *neighbours) took(began time.Time, table map[netip.Addr]link.Neighbour, err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err != nil && !n.failed {
		n.logf("pfB-DNS: the clients' MAC addresses cannot be read, those known stay: %v", err)
	}
	changed := false
	if n.at, n.failed = began, err != nil; err == nil {
		for addr, is := range table {
			changed = changed || n.table[addr].Neighbour != is
			n.table[addr] = holder{is, began}
		}
	}
	known := len(n.table)
	full := err == nil && len(n.table) > neighboursMost
	maps.DeleteFunc(n.table, func(_ netip.Addr, h holder) bool {
		return began.Sub(h.at) >= neighboursKept || full && h.at.Before(began)
	})
	if (changed || len(n.table) != known) && n.changed != nil {
		n.changed()
	}
	maps.DeleteFunc(n.absent, func(_ netip.Addr, at time.Time) bool { return began.Sub(at) >= neighboursFor })
}

// known is the MAC address that holds addr, or held it last, and whether a query that came at came can be answered with it: the last read
// began since then; or it is recent, and saw addr or failed; or a recent one was asked for addr and did not see it.
func (n *neighbours) known(addr netip.Addr, came time.Time) (string, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	last, found := n.table[addr]
	held := found && last.at.Equal(n.at)
	recent := func(at time.Time) bool { return came.Sub(at) < neighboursFor }
	switch {
	case !n.at.Before(came):
		if !held && !n.failed {
			n.absent[addr] = n.at
		}
		return last.MAC, true
	case held || n.failed:
		return last.MAC, recent(n.at)
	}
	return last.MAC, recent(n.absent[addr])
}
